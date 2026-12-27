#ifndef BENCH_CAMPAIGN_H
#define BENCH_CAMPAIGN_H

#include <stdint.h>

int64_t run_campaign(int64_t seed_id, int64_t n_entities, int64_t steps);
int64_t run_five_campaigns(int64_t n_entities, int64_t steps);

#endif
