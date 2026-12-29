//! `bastion` binary entry point.

#[tokio::main]
async fn main() {
    if let Err(error) = color_eyre::config::HookBuilder::default()
        .display_location_section(false)
        .install()
    {
        eprintln!("{error}");
    }
    if let Err(error) = bastion::cli::run().await {
        eprintln!("{}", bastion::cli::format_cli_error(&error));
        std::process::exit(1);
    }
}
