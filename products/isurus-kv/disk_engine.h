#ifndef ISURUS_KV_DISK_ENGINE_H
#define ISURUS_KV_DISK_ENGINE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include "isurus_lsm_kv.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ISURUS_KV_DISK_MAX_PATH      512u
#define ISURUS_KV_DISK_MAX_SSTS      (ISURUS_LSM_MAX_LEVELS * ISURUS_LSM_MAX_TABLES_PER_LEVEL)
#define ISURUS_KV_DISK_OK            0
#define ISURUS_KV_DISK_ERR_ARG       (-1)
#define ISURUS_KV_DISK_ERR_IO        (-2)
#define ISURUS_KV_DISK_ERR_NOMEM     (-3)
#define ISURUS_KV_DISK_ERR_CORRUPT   (-4)

typedef struct {
    uint32_t level;
    uint64_t id;
    char     filename[64];
} isurus_kv_sst_meta_t;

typedef struct {
    char                 data_dir[ISURUS_KV_DISK_MAX_PATH];
    char                 wal_path[ISURUS_KV_DISK_MAX_PATH + 32u];
    char                 manifest_path[ISURUS_KV_DISK_MAX_PATH + 32u];
    int                  wal_fd;
    uint64_t             next_sst_id;
    uint64_t             wal_bytes;
    uint64_t             fsync_count;
    uint64_t             sst_flushes;
    int                  active;
    int                  last_had_torn_tail;
    size_t               last_truncated_bytes;
    size_t               sst_meta_count;
    isurus_kv_sst_meta_t ssts[ISURUS_KV_DISK_MAX_SSTS];
} isurus_kv_disk_t;

static inline void isurus_kv_disk_init(isurus_kv_disk_t* d) {
    if (!d) {
        return;
    }
    memset(d, 0, sizeof(*d));
    d->wal_fd      = -1;
    d->next_sst_id = 1u;
}

#if !defined(_WIN32)

static inline int isurus_kv_disk_write_all(int fd, const void* buf, size_t len) {
    const uint8_t* p = (const uint8_t*)buf;
    size_t written = 0u;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ISURUS_KV_DISK_ERR_IO;
        }
        written += (size_t)n;
    }
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_read_file_alloc(const char* path,
                                                 uint8_t** out_buf,
                                                 size_t* out_len) {
    int fd;
    struct stat st;
    uint8_t* buf = NULL;
    size_t total = 0u;
    size_t pos = 0u;

    if (!path || !out_buf || !out_len) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    *out_buf = NULL;
    *out_len = 0u;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (fstat(fd, &st) != 0) {
        close(fd);
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (st.st_size < 0) {
        close(fd);
        return ISURUS_KV_DISK_ERR_IO;
    }
    total = (size_t)st.st_size;
    if (total == 0u) {
        close(fd);
        return ISURUS_KV_DISK_OK;
    }
    buf = (uint8_t*)malloc(total + 1u);
    if (!buf) {
        close(fd);
        return ISURUS_KV_DISK_ERR_NOMEM;
    }
    while (pos < total) {
        ssize_t n = read(fd, buf + pos, total - pos);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return ISURUS_KV_DISK_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        pos += (size_t)n;
    }
    close(fd);
    buf[pos] = '\0';
    *out_buf = buf;
    *out_len = pos;
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_fsync_dir(const char* dir_path) {
    int dfd = open(dir_path, O_RDONLY);
    int rc = ISURUS_KV_DISK_OK;
    if (dfd < 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (fsync(dfd) != 0) {
        /* Some filesystems (e.g., tmpfs/overlay) may return EINVAL on dir fsync */
        if (errno != EINVAL && errno != EROFS) {
            rc = ISURUS_KV_DISK_ERR_IO;
        }
    }
    close(dfd);
    return rc;
}

static inline int isurus_kv_disk_atomic_write(const char* dir_path,
                                              const char* target_path,
                                              const void* data,
                                              size_t len,
                                              uint64_t* fsync_counter) {
    char tmp_path[ISURUS_KV_DISK_MAX_PATH + 96u];
    int fd;
    int rc;

    rc = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", target_path);
    if (rc <= 0 || (size_t)rc >= sizeof(tmp_path)) {
        return ISURUS_KV_DISK_ERR_ARG;
    }

    fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    rc = isurus_kv_disk_write_all(fd, data, len);
    if (rc != ISURUS_KV_DISK_OK) {
        close(fd);
        (void)unlink(tmp_path);
        return rc;
    }
    if (fsync(fd) != 0) {
        close(fd);
        (void)unlink(tmp_path);
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (fsync_counter) {
        (*fsync_counter)++;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (dir_path) {
        (void)isurus_kv_disk_fsync_dir(dir_path);
    }
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_write_manifest(isurus_kv_disk_t* d) {
    char* buf;
    size_t cap = 4096u;
    size_t len = 0u;
    size_t i;
    int n;
    int rc;

    if (!d || !d->active) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    buf = (char*)malloc(cap);
    if (!buf) {
        return ISURUS_KV_DISK_ERR_NOMEM;
    }
    n = snprintf(buf, cap, "ISURUS_KV_MANIFEST v1\nnext_sst_id %llu\n",
                 (unsigned long long)d->next_sst_id);
    if (n <= 0 || (size_t)n >= cap) {
        free(buf);
        return ISURUS_KV_DISK_ERR_IO;
    }
    len = (size_t)n;

    for (i = 0u; i < d->sst_meta_count; i++) {
        size_t need = 128u;
        if (len + need >= cap) {
            size_t new_cap = cap * 2u;
            char* next = (char*)realloc(buf, new_cap);
            if (!next) {
                free(buf);
                return ISURUS_KV_DISK_ERR_NOMEM;
            }
            buf = next;
            cap = new_cap;
        }
        n = snprintf(buf + len, cap - len, "sst %u %llu %s\n",
                     (unsigned int)d->ssts[i].level,
                     (unsigned long long)d->ssts[i].id,
                     d->ssts[i].filename);
        if (n <= 0 || (size_t)n >= cap - len) {
            free(buf);
            return ISURUS_KV_DISK_ERR_IO;
        }
        len += (size_t)n;
    }

    rc = isurus_kv_disk_atomic_write(d->data_dir, d->manifest_path,
                                     buf, len, &d->fsync_count);
    free(buf);
    return rc;
}

static inline int isurus_kv_disk_load_manifest_and_ssts(isurus_kv_disk_t* d,
                                                        isurus_lsm_db_t* db) {
    uint8_t* mdata = NULL;
    size_t mlen = 0u;
    char* line;
    char* saveptr = NULL;
    int rc;

    rc = isurus_kv_disk_read_file_alloc(d->manifest_path, &mdata, &mlen);
    if (rc != ISURUS_KV_DISK_OK || mlen == 0u || !mdata) {
        free(mdata);
        /* No manifest yet is normal for a fresh directory */
        return ISURUS_KV_DISK_OK;
    }

    d->sst_meta_count = 0u;
    line = (char*)mdata;
    while (line && *line) {
        char* nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
            saveptr = nl + 1;
        } else {
            saveptr = NULL;
        }

        if (strncmp(line, "next_sst_id ", 12u) == 0) {
            unsigned long long nid = strtoull(line + 12u, NULL, 10);
            if ((uint64_t)nid > d->next_sst_id) {
                d->next_sst_id = (uint64_t)nid;
            }
        } else if (strncmp(line, "sst ", 4u) == 0) {
            unsigned int lvl = 0u;
            unsigned long long id = 0ull;
            char fname[64];
            fname[0] = '\0';
            if (sscanf(line + 4u, "%u %llu %63s", &lvl, &id, fname) == 3 &&
                lvl < ISURUS_LSM_MAX_LEVELS &&
                db->level_counts[lvl] < ISURUS_LSM_MAX_TABLES_PER_LEVEL &&
                d->sst_meta_count < ISURUS_KV_DISK_MAX_SSTS) {
                char sst_path[ISURUS_KV_DISK_MAX_PATH + 128u];
                uint8_t* sbuf = NULL;
                size_t slen = 0u;
                int prc = snprintf(sst_path, sizeof(sst_path), "%s/%s", d->data_dir, fname);
                if (prc > 0 && (size_t)prc < sizeof(sst_path) &&
                    isurus_kv_disk_read_file_alloc(sst_path, &sbuf, &slen) == ISURUS_KV_DISK_OK &&
                    slen > 0u) {
                    isurus_lsm_sstable_t sst;
                    isurus_lsm_sstable_init(&sst);
                    if (isurus_lsm_sstable_open(&sst, sbuf, slen) == ISURUS_LSM_OK) {
                        if (sst.max_seq >= db->next_seq) {
                            db->next_seq = sst.max_seq + 1u;
                        }
                        db->levels[lvl][db->level_counts[lvl]++] = sst;
                        d->ssts[d->sst_meta_count].level = (uint32_t)lvl;
                        d->ssts[d->sst_meta_count].id    = (uint64_t)id;
                        snprintf(d->ssts[d->sst_meta_count].filename,
                                 sizeof(d->ssts[d->sst_meta_count].filename),
                                 "%s", fname);
                        d->sst_meta_count++;
                        if ((uint64_t)id >= d->next_sst_id) {
                            d->next_sst_id = (uint64_t)id + 1u;
                        }
                    } else {
                        isurus_lsm_sstable_free(&sst);
                    }
                }
                free(sbuf);
            }
        }

        line = saveptr;
    }

    free(mdata);
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_open(isurus_kv_disk_t* d,
                                      const char* data_dir,
                                      isurus_lsm_db_t* db,
                                      isurus_lsm_wal_replay_report_t* out_report) {
    uint8_t* wal_buf = NULL;
    size_t wal_len = 0u;
    isurus_lsm_wal_replay_report_t rep;
    isurus_lsm_status_t st;
    int n;

    if (!d || !data_dir || !data_dir[0] || !db) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    if (d->active) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    isurus_kv_disk_init(d);
    memset(&rep, 0, sizeof(rep));

    n = snprintf(d->data_dir, sizeof(d->data_dir), "%s", data_dir);
    if (n <= 0 || (size_t)n >= sizeof(d->data_dir)) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    n = snprintf(d->wal_path, sizeof(d->wal_path), "%s/wal.log", d->data_dir);
    if (n <= 0 || (size_t)n >= sizeof(d->wal_path)) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    n = snprintf(d->manifest_path, sizeof(d->manifest_path), "%s/MANIFEST", d->data_dir);
    if (n <= 0 || (size_t)n >= sizeof(d->manifest_path)) {
        return ISURUS_KV_DISK_ERR_ARG;
    }

    if (mkdir(d->data_dir, 0755) != 0 && errno != EEXIST) {
        return ISURUS_KV_DISK_ERR_IO;
    }

    /* 1. Load MANIFEST and all referenced SSTables */
    (void)isurus_kv_disk_load_manifest_and_ssts(d, db);

    /* 2. Open wal.log for read/write */
    d->wal_fd = open(d->wal_path, O_RDWR | O_CREAT, 0644);
    if (d->wal_fd < 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }

    /* 3. Read existing WAL and replay valid prefix; truncate torn/corrupt tail */
    if (isurus_kv_disk_read_file_alloc(d->wal_path, &wal_buf, &wal_len) != ISURUS_KV_DISK_OK) {
        close(d->wal_fd);
        d->wal_fd = -1;
        return ISURUS_KV_DISK_ERR_IO;
    }

    if (wal_len > 0u) {
        st = isurus_lsm_db_recover(db, wal_buf, wal_len, &rep);
        if (st == ISURUS_LSM_ERR_CORRUPT) {
            /* Cleanly salvage the valid prefix before the corrupted trailing frame */
            size_t valid_len = rep.valid_bytes;
            isurus_lsm_wal_replay_report_t salvaged;
            memset(&salvaged, 0, sizeof(salvaged));
            isurus_lsm_memtable_clear(&db->memtable);
            if (valid_len > 0u) {
                (void)isurus_lsm_db_recover(db, wal_buf, valid_len, &salvaged);
            } else {
                isurus_lsm_buf_clear(&db->wal);
            }
            rep = salvaged;
            rep.had_torn_tail = true;
            rep.valid_bytes   = valid_len;
        } else if (st != ISURUS_LSM_OK) {
            free(wal_buf);
            close(d->wal_fd);
            d->wal_fd = -1;
            return ISURUS_KV_DISK_ERR_IO;
        }

        if (rep.had_torn_tail || rep.valid_bytes < wal_len) {
            d->last_had_torn_tail   = 1;
            d->last_truncated_bytes = wal_len - rep.valid_bytes;
            if (ftruncate(d->wal_fd, (off_t)rep.valid_bytes) != 0 ||
                fsync(d->wal_fd) != 0) {
                free(wal_buf);
                close(d->wal_fd);
                d->wal_fd = -1;
                return ISURUS_KV_DISK_ERR_IO;
            }
            d->fsync_count++;
        }
        d->wal_bytes = (uint64_t)rep.valid_bytes;
    }
    free(wal_buf);

    if (lseek(d->wal_fd, (off_t)d->wal_bytes, SEEK_SET) < 0) {
        close(d->wal_fd);
        d->wal_fd = -1;
        return ISURUS_KV_DISK_ERR_IO;
    }

    if (out_report) {
        *out_report = rep;
    }
    d->active = 1;
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_append_wal(isurus_kv_disk_t* d,
                                            const uint8_t* frame,
                                            size_t len) {
    int rc;
    if (!d || !d->active || d->wal_fd < 0) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    if (len == 0u) {
        return ISURUS_KV_DISK_OK;
    }
    rc = isurus_kv_disk_write_all(d->wal_fd, frame, len);
    if (rc != ISURUS_KV_DISK_OK) {
        return rc;
    }
    if (fsync(d->wal_fd) != 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    d->wal_bytes += (uint64_t)len;
    d->fsync_count++;
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_truncate_wal(isurus_kv_disk_t* d) {
    if (!d || !d->active || d->wal_fd < 0) {
        return ISURUS_KV_DISK_ERR_ARG;
    }
    if (ftruncate(d->wal_fd, 0) != 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (lseek(d->wal_fd, 0, SEEK_SET) < 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    if (fsync(d->wal_fd) != 0) {
        return ISURUS_KV_DISK_ERR_IO;
    }
    d->wal_bytes = 0u;
    d->fsync_count++;
    return ISURUS_KV_DISK_OK;
}

static inline int isurus_kv_disk_save_all_sstables(isurus_kv_disk_t* d,
                                                   const isurus_lsm_db_t* db) {
    char old_files[ISURUS_KV_DISK_MAX_SSTS][64];
    size_t old_count;
    size_t i;
    uint32_t lvl;
    int rc;

    if (!d || !d->active || !db) {
        return ISURUS_KV_DISK_ERR_ARG;
    }

    old_count = d->sst_meta_count;
    for (i = 0u; i < old_count; i++) {
        memcpy(old_files[i], d->ssts[i].filename, sizeof(old_files[i]));
    }

    d->sst_meta_count = 0u;
    for (lvl = 0u; lvl < ISURUS_LSM_MAX_LEVELS; lvl++) {
        uint32_t j;
        for (j = 0u; j < db->level_counts[lvl]; j++) {
            const isurus_lsm_sstable_t* sst = &db->levels[lvl][j];
            uint64_t id = d->next_sst_id++;
            char fname[64];
            char full_path[ISURUS_KV_DISK_MAX_PATH + 128u];
            int n;

            if (d->sst_meta_count >= ISURUS_KV_DISK_MAX_SSTS) {
                return ISURUS_KV_DISK_ERR_IO;
            }
            n = snprintf(fname, sizeof(fname), "sstable_%04llu.sst",
                         (unsigned long long)id);
            if (n <= 0 || (size_t)n >= sizeof(fname)) {
                return ISURUS_KV_DISK_ERR_IO;
            }
            n = snprintf(full_path, sizeof(full_path), "%s/%s", d->data_dir, fname);
            if (n <= 0 || (size_t)n >= sizeof(full_path)) {
                return ISURUS_KV_DISK_ERR_IO;
            }
            rc = isurus_kv_disk_atomic_write(d->data_dir, full_path,
                                             sst->buf.data, sst->buf.len,
                                             &d->fsync_count);
            if (rc != ISURUS_KV_DISK_OK) {
                return rc;
            }
            d->ssts[d->sst_meta_count].level = lvl;
            d->ssts[d->sst_meta_count].id    = id;
            memcpy(d->ssts[d->sst_meta_count].filename, fname, sizeof(fname));
            d->sst_meta_count++;
            d->sst_flushes++;
        }
    }

    rc = isurus_kv_disk_write_manifest(d);
    if (rc != ISURUS_KV_DISK_OK) {
        return rc;
    }

    /* Best-effort cleanup of superseded SSTables after MANIFEST is durable */
    for (i = 0u; i < old_count; i++) {
        char old_path[ISURUS_KV_DISK_MAX_PATH + 128u];
        int n = snprintf(old_path, sizeof(old_path), "%s/%s", d->data_dir, old_files[i]);
        if (n > 0 && (size_t)n < sizeof(old_path)) {
            (void)unlink(old_path);
        }
    }
    return ISURUS_KV_DISK_OK;
}

static inline void isurus_kv_disk_close(isurus_kv_disk_t* d) {
    if (!d) {
        return;
    }
    if (d->wal_fd >= 0) {
        (void)fsync(d->wal_fd);
        close(d->wal_fd);
        d->wal_fd = -1;
    }
    d->active = 0;
}

#else /* _WIN32 stubs */

static inline int isurus_kv_disk_open(isurus_kv_disk_t* d,
                                      const char* data_dir,
                                      isurus_lsm_db_t* db,
                                      isurus_lsm_wal_replay_report_t* out_report) {
    (void)d; (void)data_dir; (void)db; (void)out_report;
    return ISURUS_KV_DISK_ERR_IO;
}

static inline int isurus_kv_disk_append_wal(isurus_kv_disk_t* d,
                                            const uint8_t* frame,
                                            size_t len) {
    (void)d; (void)frame; (void)len;
    return ISURUS_KV_DISK_ERR_IO;
}

static inline int isurus_kv_disk_truncate_wal(isurus_kv_disk_t* d) {
    (void)d;
    return ISURUS_KV_DISK_ERR_IO;
}

static inline int isurus_kv_disk_save_all_sstables(isurus_kv_disk_t* d,
                                                   const isurus_lsm_db_t* db) {
    (void)d; (void)db;
    return ISURUS_KV_DISK_ERR_IO;
}

static inline void isurus_kv_disk_close(isurus_kv_disk_t* d) {
    if (d) {
        d->active = 0;
    }
}

#endif /* !_WIN32 */

#ifdef __cplusplus
}
#endif

#endif /* ISURUS_KV_DISK_ENGINE_H */
