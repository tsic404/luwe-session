use luwe_session::schema::{SCHEMA_MAJOR, SCHEMA_MINOR};

fn main() {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!(
            "luwe-session {} (schema {}.{})",
            env!("CARGO_PKG_VERSION"),
            SCHEMA_MAJOR,
            SCHEMA_MINOR
        );
        return;
    }
    if let Err(error) = luwe_session::runtime::run() {
        eprintln!("luwe-session: {error}");
        std::process::exit(1);
    }
}
