mod test_s3_client

import s3_client

pub fn test_bucket_and_key_validation() -> bool {
    let mut ok = true
    if !is_valid_bucket_name("my-prod-bucket-01") { ok = false }
    if !is_valid_bucket_name("r2.assets.2026") { ok = false }
    if is_valid_bucket_name("ab") { ok = false }
    if is_valid_bucket_name("UpperCase") { ok = false }
    if is_valid_bucket_name("-bad-start") { ok = false }
    if is_valid_bucket_name("bad-end-") { ok = false }
    if is_valid_bucket_name("bad..dots") { ok = false }
    if is_valid_bucket_name("bad\r\nbucket") { ok = false }

    if !is_valid_object_key("uploads/2026/report.pdf") { ok = false }
    if is_valid_object_key("") { ok = false }
    if is_valid_object_key("/leading-slash.txt") { ok = false }
    if is_valid_object_key("../etc/passwd") { ok = false }
    if is_valid_object_key("a/b/../c") { ok = false }
    if is_valid_object_key("bad\r\nkey") { ok = false }

    if !is_valid_amz_date("20130524T000000Z") { ok = false }
    if is_valid_amz_date("2013-05-24T00:00Z") { ok = false }
    if !is_valid_expires(3600) { ok = false }
    if is_valid_expires(0) { ok = false }
    if is_valid_expires(604801) { ok = false }
    return ok
}

pub fn test_rfc3986_and_sigv4_builders() -> bool {
    let mut ok = true
    if !str_eq(encode_uri_path("docs/hello world+1.txt"), "/docs/hello%20world%2B1.txt") {
        ok = false
    }
    if !str_eq(encode_uri_component("a/b:c", true), "a%2Fb%3Ac") {
        ok = false
    }

    match build_credential_scope("20130524T000000Z", "us-east-1", "s3") {
        Ok(cred_scope) => {
            if !str_eq(cred_scope, "20130524/us-east-1/s3/aws4_request") { ok = false }
            let empty_sha = empty_payload_sha256()
            let ch = "host:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n"
            match build_canonical_request("GET", "/test.txt", "", ch, "host;x-amz-content-sha256;x-amz-date", empty_sha) {
                Ok(creq) => {
                    if !str_starts_with(creq, "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\n") {
                        ok = false
                    }
                    if !str_ends_with(creq, empty_sha) { ok = false }
                }
                Err(_) => { ok = false }
            }

            let fake_hash = "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
            match build_string_to_sign("20130524T000000Z", cred_scope, fake_hash) {
                Ok(sts) => {
                    let expected = "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
                    if !str_eq(sts, expected) { ok = false }
                }
                Err(_) => { ok = false }
            }

            let sig = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            match build_authorization_header("AKIAIOSFODNN7EXAMPLE", cred_scope, "host;x-amz-content-sha256;x-amz-date", sig) {
                Ok(auth) => {
                    if !str_starts_with(auth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
                        ok = false
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }
    return ok
}

pub fn test_presigned_url_builder_and_guards() -> bool {
    let mut ok = true
    match build_presigned_query("AKIAIOSFODNN7EXAMPLE", "auto", "s3", "20261227T090000Z", 900, "host", "") {
        Ok(q) => {
            if !str_starts_with(q, "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261227%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261227T090000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host") {
                ok = false
            }
            let sig = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            match build_presigned_url("https", "acct.r2.cloudflarestorage.com", "prod-media", "img/logo 1.png", q, sig) {
                Ok(url) => {
                    if !str_starts_with(url, "https://acct.r2.cloudflarestorage.com/prod-media/img/logo%201.png?X-Amz-Algorithm=AWS4-HMAC-SHA256") {
                        ok = false
                    }
                    if !str_ends_with(url, str_concat("&X-Amz-Signature=", sig)) {
                        ok = false
                    }
                }
                Err(_) => { ok = false }
            }
        }
        Err(_) => { ok = false }
    }

    // Invalid expiry (> 7 days) rejected
    match build_presigned_query("AKIA", "us-east-1", "s3", "20261227T090000Z", 700000, "host", "") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    // Bad signature hex rejected
    match build_presigned_url("https", "s3.amazonaws.com", "my-bucket", "a.txt", "X-Amz-Expires=60", "not-hex") {
        Ok(_) => { ok = false }
        Err(_) => {}
    }
    return ok
}
