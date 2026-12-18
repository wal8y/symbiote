use symbiote_intel::Intel;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().unwrap_or_else(|| "data".into());
    let intel = Intel::open(&dir);
    let rest: Vec<String> = args.collect();
    if rest.iter().any(|a| a == "--refresh") {
        let status = intel.refresh(false).await;
        println!("{}", serde_json::to_string_pretty(&status).unwrap());
    }
    for ip in rest.iter().filter(|a| !a.starts_with("--")) {
        match intel.lookup_str(ip) {
            Some(info) => println!("{}", serde_json::to_string(&info).unwrap()),
            None => println!("{ip}: not an IP"),
        }
    }
}
