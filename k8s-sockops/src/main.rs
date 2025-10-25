use aya::{
    include_bytes_aligned,
    programs::{CgroupAttachMode, SockOps},
    Ebpf,
};
use aya_log::EbpfLogger;
use clap::Parser;
use log::{info, warn};
use std::{
    fs::File,
    path::PathBuf,
};

#[derive(Debug, Parser)]
struct Opt {
    /// Cgroup path(s) to attach to
    #[clap(short, long, required = true)]
    cgroup: Vec<PathBuf>,
    
    /// Enable verbose logging
    #[clap(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    let opt = Opt::parse();

    env_logger::init_from_env(
        env_logger::Env::default().filter_or(
            env_logger::DEFAULT_FILTER_ENV,
            if opt.verbose { "debug" } else { "info" },
        ),
    );

    // Load eBPF bytecode
    #[cfg(debug_assertions)]
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/k8s-sockops-ebpf"
    ))?;
    #[cfg(not(debug_assertions))]
    let mut bpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/k8s-sockops-ebpf"
    ))?;

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("Failed to initialize eBPF logger: {}", e);
    }

    // Attach SockOps program to each cgroup
    let program: &mut SockOps = bpf.program_mut("sockops_handler").unwrap().try_into()?;
    program.load()?;
    
    let mut _links = Vec::new();
    for cgroup_path in &opt.cgroup {
        info!("Attaching to cgroup: {:?}", cgroup_path);
        let file = File::open(cgroup_path)?;
        // aya 0.13 requires CgroupAttachMode parameter
        let link_id = program.attach(file, CgroupAttachMode::Single)?;
        _links.push(link_id);
    }

    info!("eBPF sockops program loaded and attached successfully!");
    info!("Socket acceleration is now active. Press Ctrl+C to exit.");

    // Keep the program running
    tokio::signal::ctrl_c().await?;
    info!("Shutting down...");

    Ok(())
}
