mod extract;
mod finding;
mod normalize;
mod scanner;
mod symbols;

use clap::Parser;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "cryptobom-ast",
    version,
    about = "Tree-sitter static cryptographic AST scanner for CryptoBOM-Guard"
)]
struct Cli {
    /// Path to source repository or directory to scan
    #[arg(short, long, default_value = ".")]
    path: PathBuf,

    /// Optional JSON output file path (prints to stdout if omitted)
    #[arg(short, long)]
    output: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let findings = scanner::scan_directory(&cli.path);
    let json = serde_json::to_string_pretty(&findings)?;

    if let Some(output_path) = cli.output {
        fs::write(&output_path, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }

    Ok(())
}
