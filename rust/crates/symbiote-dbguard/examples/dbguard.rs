#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let dsn = args.next().unwrap_or_default();
    match cmd.as_str() {
        "audit" => match symbiote_dbguard::audit(&dsn).await {
            Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
            Err(e) => println!("error: {e}"),
        },
        "watch" => match symbiote_dbguard::watch(&dsn).await {
            Ok(threats) => println!("{}", serde_json::to_string_pretty(&threats).unwrap()),
            Err(e) => println!("error: {e}"),
        },
        "apply" => {
            let sql = args.next().unwrap_or_default();
            let tx = args.next().as_deref() == Some("tx");
            println!("{:?}", symbiote_dbguard::apply(&dsn, &sql, tx).await);
        }
        _ => println!("usage: audit|watch|apply <dsn> [sql] [tx]"),
    }
}
