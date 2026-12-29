use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

fn test_outbound(label: &str, addr: &str) -> bool {
    let sock: SocketAddr = addr.parse().unwrap();
    match TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => {
            println!("  [ALLOWED] {label} ({addr}) -> Connected!");
            true
        }
        Err(e) => {
            println!("  [BLOCKED] {label} ({addr}) -> Failed ({e})");
            false
        }
    }
}

fn run_check() {
    println!("Testing outbound internet connectivity...");
    let cf = test_outbound("Cloudflare HTTP", "1.1.1.1:80");
    let gdns = test_outbound("Google DNS", "8.8.8.8:53");

    if cf || gdns {
        println!("\nResult: ONLINE (Outbound traffic is ALLOWED)");
    } else {
        println!("\nResult: OFFLINE / BLOCKED (Outbound traffic is BLOCKED)");
    }
}

fn main() {
    println!("==========================================");
    println!("   Easy Waller — Dummy Network Test App   ");
    println!("==========================================");
    println!(
        "Exe path: {}\n",
        std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "unknown".to_string())
    );

    let mut input = String::new();
    loop {
        run_check();
        print!("\nPress Enter to re-test, or type 'q' + Enter to quit: ");
        let _ = io::stdout().flush();
        input.clear();
        if io::stdin().read_line(&mut input).is_err() {
            break;
        }
        if input.trim().eq_ignore_ascii_case("q") {
            break;
        }
        println!();
    }
}
