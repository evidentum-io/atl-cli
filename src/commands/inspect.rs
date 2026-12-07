//! Inspect command implementation

use crate::cli::{Args, InspectArgs};
use crate::error::CliError;
use crate::verify::display_name::report_safe;
use crate::verify::single::load_receipt;

/// Any displayed receipt value as one safe line of text.
fn safe<T: std::fmt::Display + ?Sized>(value: &T) -> String {
    report_safe(&value.to_string()).into_owned()
}

/// Execute the inspect command
pub fn execute(inspect_args: &InspectArgs, args: &Args) -> Result<(), CliError> {
    // Load the receipt
    let receipt = load_receipt(&inspect_args.receipt)?;

    // Output based on format
    if args.json {
        // JSON output - serialize the receipt
        let json_str = serde_json::to_string_pretty(&receipt)?;
        println!("{}", json_str);
    } else if !args.quiet {
        // Human-readable output
        println!("Receipt Contents");
        println!("================");
        println!();
        println!("Spec Version: {}", safe(&receipt.spec_version()));
        println!();
        println!("Entry:");
        println!("  ID: {}", safe(&receipt.entry().id));
        println!("  Payload Hash: {}", safe(&receipt.entry().payload_hash));
        println!("  Metadata Hash: {}", safe(&receipt.entry().metadata_hash));
        println!(
            "  Metadata: {}",
            safe(&serde_json::to_string(&receipt.entry().metadata)?)
        );
        println!();
        println!("Proof:");
        println!("  Tree Size: {}", safe(&receipt.proof().tree_size));
        println!("  Leaf Index: {}", safe(&receipt.proof().leaf_index));
        println!("  Root Hash: {}", safe(&receipt.proof().root_hash));
        println!(
            "  Inclusion Path: {} hashes",
            receipt.proof().inclusion_path.len()
        );
        println!();
        println!("Checkpoint:");
        println!("  Origin: {}", safe(&receipt.proof().checkpoint.origin));
        println!(
            "  Tree Size: {}",
            safe(&receipt.proof().checkpoint.tree_size)
        );
        println!(
            "  Root Hash: {}",
            safe(&receipt.proof().checkpoint.root_hash)
        );
        println!(
            "  Timestamp: {}",
            safe(&receipt.proof().checkpoint.timestamp)
        );
        println!("  Key ID: {}", safe(&receipt.proof().checkpoint.key_id));

        if let Some(super_proof) = &receipt.super_proof() {
            println!();
            println!("Super Proof:");
            println!(
                "  Genesis Super Root: {}",
                safe(&super_proof.genesis_super_root)
            );
            println!("  Super Tree Size: {}", safe(&super_proof.super_tree_size));
            println!("  Data Tree Index: {}", safe(&super_proof.data_tree_index));
            println!("  Super Root: {}", safe(&super_proof.super_root));
            println!("  Inclusion Path: {} hashes", super_proof.inclusion.len());
            println!(
                "  Consistency to Origin: {} hashes",
                super_proof.consistency_to_origin.len()
            );
        }

        if !receipt.anchors().is_empty() {
            println!();
            println!("Anchors: {}", receipt.anchors().len());
        }
    }

    Ok(())
}
