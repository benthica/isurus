#include "campaign.h"
#include <inttypes.h>
#include <stdio.h>

int main(void) {
    const int64_t n_entities = 192;
    const int64_t steps_per_campaign = 240;
    int64_t checksum = run_five_campaigns(n_entities, steps_per_campaign);
    printf("checksum=%" PRId64 "\n", checksum);
    printf("campaigns=5\n");
    printf("steps=%" PRId64 "\n", 5 * steps_per_campaign);
    printf("frames=%" PRId64 "\n", 5 * steps_per_campaign);
    return 0;
}
