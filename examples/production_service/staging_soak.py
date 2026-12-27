#!/usr/bin/env python3
"""Run the production service soak against a Kubernetes staging service."""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import http.client
import json
import math
from pathlib import Path
import re
import subprocess
from typing import TextIO
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

import soak


class ClusterSampler:
    def __init__(self, args: argparse.Namespace, output: TextIO) -> None:
        self.args = args
        self.output = output
        self.writer = csv.writer(output)
        self.writer.writerow(("timestamp_utc", "elapsed_s", "pod", "uid", "image_id", "restarts", "rss_kib"))
        self.initial_pods: dict[str, tuple[str, str, int]] | None = None
        self.warmup_rss: dict[str, float] | None = None

    def pods(self) -> dict[str, tuple[str, str, int]]:
        args = self.args
        result = subprocess.run(
            ["kubectl", "--context", args.context, "--namespace", args.namespace,
             "--request-timeout=5s", "get", "pods", "--selector", args.selector, "-o", "json"],
            check=True, capture_output=True, text=True, timeout=7,
        )
        pods = {}
        for pod in json.loads(result.stdout)["items"]:
            metadata, spec, status = pod["metadata"], pod["spec"], pod["status"]
            name = metadata["name"]
            containers = {item["name"]: item["image"] for item in spec["containers"]}
            if containers.get(args.container) != args.image:
                raise RuntimeError(f"{name} does not use the expected pinned image")
            pod_ready = any(
                condition["type"] == "Ready" and condition["status"] == "True"
                for condition in status.get("conditions", [])
            )
            containers_status = {item["name"]: item for item in status.get("containerStatuses", [])}
            app = containers_status.get(args.container, {})
            if metadata.get("deletionTimestamp") or not pod_ready or not app.get("ready") or not app.get("imageID"):
                raise RuntimeError(f"{name} is not ready with an observed image ID")
            pods[name] = (metadata["uid"], app["imageID"], app["restartCount"])
        if len(pods) != args.replicas:
            raise RuntimeError(f"expected {args.replicas} ready pods, found {len(pods)}")
        return pods

    def rss(self) -> dict[str, float]:
        args = self.args
        metric = (
            "container_memory_rss{namespace=" + json.dumps(args.namespace)
            + ",container=" + json.dumps(args.container) + "}"
        )
        # Prometheus may return an old sample inside its lookback window.
        query = f"max by (pod) ({metric} and (time() - timestamp({metric}) < {args.rss_max_age}))"
        url = args.prometheus.rstrip("/") + "/api/v1/query?" + urlencode({"query": query})
        with urlopen(url, timeout=5) as response:
            data = json.load(response)
        if data.get("status") != "success" or data["data"]["resultType"] != "vector":
            raise RuntimeError("Prometheus did not return an RSS vector")
        return {
            item["metric"]["pod"]: float(item["value"][1]) / 1024
            for item in data["data"]["result"] if item["metric"].get("pod")
        }

    def sample(self, elapsed: float) -> None:
        try:
            pods = self.pods()
            rss = self.rss()
            timestamp = datetime.now(timezone.utc).isoformat()
            for name, (uid, image_id, restarts) in sorted(pods.items()):
                self.writer.writerow((timestamp, round(elapsed, 3), name, uid, image_id, restarts, rss.get(name)))
            self.output.flush()

            if self.initial_pods is None:
                self.initial_pods = pods
            if pods != self.initial_pods:
                changed = sorted(name for name in pods.keys() | self.initial_pods.keys()
                                 if pods.get(name) != self.initial_pods.get(name))
                raise RuntimeError(f"pod identity, image ID, or restart count changed: {', '.join(changed)}")

            for name in sorted(pods):
                if name not in rss or not math.isfinite(rss[name]) or rss[name] < 0:
                    raise RuntimeError(f"missing or invalid fresh RSS for {name}")
            if elapsed >= self.args.warmup:
                if self.warmup_rss is None:
                    self.warmup_rss = {name: rss[name] for name in pods}
                    if elapsed >= self.args.duration:
                        raise RuntimeError("no earlier post-warmup RSS baseline")
                for name in sorted(pods):
                    growth = rss[name] - self.warmup_rss[name]
                    if growth > self.args.max_rss_growth_kib:
                        raise RuntimeError(f"{name} RSS grew by {growth:.1f} KiB > {self.args.max_rss_growth_kib} KiB")
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"kubectl pod query failed: {exc.stderr.strip()}") from exc
        except (OSError, http.client.HTTPException, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, IndexError) as exc:
            raise RuntimeError(f"cluster telemetry unavailable: {exc}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True, help="Kubeconfig context for staging")
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--selector", required=True, help="Pod label selector for the staging Service")
    parser.add_argument("--container", required=True, help="Application container name")
    parser.add_argument("--replicas", required=True, type=int)
    parser.add_argument("--image", required=True, help="Exact application image reference, including @sha256 digest")
    parser.add_argument("--commit", required=True, help="Full source commit SHA used to build the application image")
    parser.add_argument("--host", required=True, help="Staging Service host reachable over HTTP from the load runner")
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--prometheus", required=True, help="Base URL for the staging Prometheus HTTP API")
    parser.add_argument("--report-dir", required=True, type=Path, help="New directory for this run's evidence")
    parser.add_argument("--duration", type=float, default=86400)
    parser.add_argument("--warmup", type=float, default=60)
    parser.add_argument("--sample-interval", type=float, default=60)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--rss-max-age", type=int, default=120, help="Maximum age of a Prometheus RSS sample in seconds")
    parser.add_argument("--max-rss-growth-kib", type=int, default=32768)
    parser.add_argument("--max-error-rate", type=float, default=0.0001)
    parser.add_argument("--max-p99-ms", type=float, default=25.0)
    args = parser.parse_args()

    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", args.image):
        parser.error("--image must include a sha256 digest")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit must be a full 40-character commit SHA")
    if not args.context.strip() or not args.namespace.strip() or not args.selector.strip() or not args.container.strip():
        parser.error("context, namespace, selector, and container must be non-empty")
    endpoint = urlsplit(args.prometheus)
    if endpoint.scheme not in ("http", "https") or not endpoint.hostname or endpoint.username is not None or endpoint.query or endpoint.fragment:
        parser.error("--prometheus must be an HTTP(S) base URL without credentials, query, or fragment")
    if args.replicas < 1 or args.concurrency < 1 or not 1 <= args.port <= 65535:
        parser.error("replicas and concurrency must be positive and port must be in 1..65535")
    if not all(math.isfinite(value) for value in (args.duration, args.warmup, args.sample_interval,
                                                 args.max_error_rate, args.max_p99_ms)):
        parser.error("timing and threshold values must be finite")
    if not 0 <= args.warmup < args.duration or args.sample_interval <= 0:
        parser.error("require 0 <= warmup < duration and a positive sample interval")
    if args.rss_max_age < 1 or args.max_rss_growth_kib < 0 or not 0 <= args.max_error_rate <= 1 or args.max_p99_ms <= 0:
        parser.error("invalid RSS, error-rate, or latency threshold")

    try:
        args.report_dir.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    metadata = {key: value for key, value in vars(args).items() if key != "report_dir"}
    metadata["started_at_utc"] = datetime.now(timezone.utc).isoformat()
    (args.report_dir / "staging.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    with (args.report_dir / "pods.csv").open("w", newline="", encoding="utf-8") as output:
        sampler = ClusterSampler(args, output)
        return soak.main(
            ["--host", args.host, "--port", str(args.port), "--duration", str(args.duration),
             "--warmup", str(args.warmup), "--sample-interval", str(args.sample_interval),
             "--concurrency", str(args.concurrency), "--max-error-rate", str(args.max_error_rate),
             "--max-p99-ms", str(args.max_p99_ms), "--report-csv", str(args.report_dir / "soak.csv"),
             "--report-json", str(args.report_dir / "soak.json")],
            expected_mode="postgres", sample_cluster=sampler.sample,
        )


if __name__ == "__main__":
    raise SystemExit(main())
