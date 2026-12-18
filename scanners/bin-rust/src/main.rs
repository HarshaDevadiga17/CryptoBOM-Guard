mod constants;
mod finding;
mod inspector;
mod oid;
mod symbols;

use clap::Parser;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "cryptobom-bin",
    version,
    about = "Compiled binary and container image cryptographic scanner for CryptoBOM-Guard"
)]
struct Cli {
    /// Path to compiled binary or directory to scan
    #[arg(short, long)]
    path: Option<PathBuf>,

    /// Path to a Docker/OCI image tarball (.tar) to scan layer-by-layer (Day 11)
    #[arg(long)]
    image_tar: Option<PathBuf>,

    /// Optional JSON output file path (prints to stdout if omitted)
    #[arg(short, long)]
    output: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let findings = match (&cli.path, &cli.image_tar) {
        (Some(p), None) => {
            if !p.exists() {
                return Err(format!("binary scan path does not exist: {}", p.display()).into());
            }
            inspector::scan_path(p)
        }
        (None, Some(tar_path)) => {
            if !tar_path.exists() {
                return Err(format!("image tar does not exist: {}", tar_path.display()).into());
            }
            eprintln!(
                "cryptobom-bin: image tar scanning for {} arrives on Day 11",
                tar_path.display()
            );
            Vec::new()
        }
        _ => {
            return Err(
                "specify exactly one of --path <dir|file> or --image-tar <archive.tar>".into(),
            );
        }
    };

    let json = serde_json::to_string_pretty(&findings)?;
    if let Some(output_path) = cli.output {
        if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(&output_path, format!("{json}\n"))?;
    } else {
        println!("{json}");
    }

    Ok(())
}
