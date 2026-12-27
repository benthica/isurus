mod campaign;
mod physics;
mod render;
mod rng;

fn main() {
    let n_entities: usize = 192;
    let steps_per_campaign: i64 = 240;
    let checksum = campaign::run_five_campaigns(n_entities, steps_per_campaign);
    println!("checksum={}", checksum);
    println!("campaigns=5");
    println!("steps={}", 5 * steps_per_campaign);
    println!("frames={}", 5 * steps_per_campaign);
}
