mod main

import campaign

pub fn main() -> i64
    uses [IO]
{
    let n_entities = 192
    let steps_per_campaign = 240
    let checksum = run_five_campaigns(n_entities, steps_per_campaign)
    print(str_concat("checksum=", i64_to_str(checksum)))
    print("campaigns=5")
    print(str_concat("steps=", i64_to_str(5 * steps_per_campaign)))
    print(str_concat("frames=", i64_to_str(5 * steps_per_campaign)))
    return 0
}
