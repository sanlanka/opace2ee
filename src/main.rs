use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "opace2ee")]
#[command(about = "Open Protocol Auditor for End-to-End Encryption")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run an E2EE protocol audit
    Audit {
        /// Protocol to audit
        #[arg(long, default_value = "signal")]
        protocol: String,

        /// Generate PDF report
        #[arg(long)]
        pdf: bool,

        /// Generate JSON report
        #[arg(long)]
        json: bool,

        /// Output directory
        #[arg(long, default_value = "./output")]
        output: PathBuf,
    },
    /// List available protocols
    List,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::List => {
            let protocols = opace2ee::available_protocols();
            println!("Available protocols:");
            for p in &protocols {
                println!("  {}", p);
            }
            Ok(())
        }
        Commands::Audit {
            protocol,
            pdf,
            json,
            output,
        } => {
            println!("opacE2EE — Running audit for protocol: {}", protocol);
            println!();

            let result = opace2ee::run_audit(&protocol).context("Audit failed")?;

            // Print summary to stdout
            println!("Protocol: {} v{}", result.protocol, result.version);
            println!("Run ID:   {}", result.run_id);
            println!();

            for dim in &result.dimensions {
                let pct = if dim.max_score > 0.0 {
                    (dim.score / dim.max_score) * 100.0
                } else {
                    0.0
                };
                let passed = dim.tests.iter().filter(|t| t.passed).count();
                let total = dim.tests.len();

                println!(
                    "  {:30} {:.1}/{:.1} ({:.0}%) [{}/{}]   weight: {}%",
                    dim.name, dim.score, dim.max_score, pct, passed, total, dim.weight_percent
                );

                for test in &dim.tests {
                    let icon = if test.passed { "PASS" } else { "FAIL" };
                    println!("    [{}] {}", icon, test.name);
                }
                println!();
            }

            println!("Overall Score: {:.1} / 100", result.overall_score);
            println!();

            // Generate reports
            if json {
                let path = opace2ee::report::json::write_json_report(&result, &output)?;
                println!("JSON report: {}", path);
            }

            if pdf {
                let path = opace2ee::report::pdf::write_pdf_report(&result, &output)?;
                println!("PDF report:  {}", path);
            }

            if !json && !pdf {
                println!("Tip: use --json and/or --pdf to generate report files.");
            }

            Ok(())
        }
    }
}
