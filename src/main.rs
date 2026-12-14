use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use colored::*;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const ALPINE_MIRROR: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/x86_64/netboot";

#[derive(Parser)]
#[command(name = "ebox")]
#[command(about = "Ephemeral Security Sandbox - Run untrusted files in disposable micro-VMs", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Download and prepare the lightweight Alpine micro-VM kernel
    Init,
    /// Check system readiness (QEMU, Hypervisor, Sandbox Image)
    Doctor,
    /// Execute a suspicious file inside an isolated ephemeral sandbox
    Run {
        /// Path to the target file (.sh, .py, .elf, etc.)
        file: PathBuf,

        /// Network mode: none (air-gapped) or monitor (capture DNS/TCP)
        #[arg(short, long, default_value = "none")]
        net: String,

        /// RAM allocation in MB
        #[arg(short, long, default_value_t = 512)]
        memory: u32,
    },
}

fn find_qemu() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where").arg("qemu-system-x86_64").output() {
        if output.status.success() {
            let path_str = String::from_utf8_lossy(&output.stdout);
            if let Some(first_line) = path_str.lines().next() {
                return Some(PathBuf::from(first_line.trim()));
            }
        }
    }

    let common_paths = [
        r"C:\Program Files\qemu\qemu-system-x86_64.exe",
        r"C:\Program Files (x86)\qemu\qemu-system-x86_64.exe",
    ];

    for p in common_paths {
        let path = Path::new(p);
        if path.exists() {
            return Some(path.to_path_buf());
        }
    }

    None
}

fn decode_hex_addr(hex_pair: &str) -> String {
    let parts: Vec<&str> = hex_pair.split(':').collect();
    if parts.len() != 2 {
        return hex_pair.to_string();
    }
    let ip_num = u32::from_str_radix(parts[0], 16).unwrap_or(0);
    let port = u16::from_str_radix(parts[1], 16).unwrap_or(0);
    let ip = Ipv4Addr::from(ip_num.to_le_bytes());
    format!("{}:{}", ip, port)
}

fn download_file(url: &str, dest: &Path) -> Result<()> {
    println!("  {} Downloading {} ...", "[*]".cyan(), url.dimmed());
    let resp = ureq::get(url)
        .call()
        .with_context(|| format!("Failed to download {}", url))?;

    let mut reader = resp.into_reader();
    let mut file = File::create(dest)?;
    let mut buffer = [0u8; 8192];
    let mut total_bytes = 0u64;

    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        file.write_all(&buffer[..n])?;
        total_bytes += n as u64;
    }

    if total_bytes < 1_000_000 {
        anyhow::bail!(
            "Downloaded file {} is too small ({} bytes). Check internet connection and retry.",
            dest.display(),
            total_bytes
        );
    }

    println!(
        "  {} Saved {} ({:.2} MB)",
        "[OK]".green().bold(),
        dest.display(),
        total_bytes as f64 / 1_048_576.0
    );
    Ok(())
}

fn run_init() -> Result<()> {
    println!("{}", "[*] Initializing EphemeralBox Micro-VM Assets...\n".cyan().bold());
    fs::create_dir_all("assets")?;

    let vmlinuz = Path::new("assets/vmlinuz");
    let initramfs = Path::new("assets/initramfs.img");

    download_file(&format!("{}/vmlinuz-virt", ALPINE_MIRROR), vmlinuz)?;
    download_file(&format!("{}/initramfs-virt", ALPINE_MIRROR), initramfs)?;

    println!("\n{}", "[+] Micro-VM kernel ready. Run 'ebox doctor' to verify.".green().bold());
    Ok(())
}

fn run_doctor() -> Result<()> {
    println!("{}", "[*] Running EphemeralBox System Diagnostics...\n".cyan().bold());

    match find_qemu() {
        Some(path) => {
            println!("  {} QEMU Engine   : {}", "[OK]".green().bold(), path.display());
            let ver = Command::new(&path).arg("--version").output()?;
            let ver_line = String::from_utf8_lossy(&ver.stdout)
                .lines()
                .next()
                .unwrap_or("Unknown")
                .to_string();
            println!("       Version       : {}", ver_line.dimmed());
        }
        None => {
            println!("  {} QEMU Engine   : {}", "[MISSING]".red().bold(), "Not found");
        }
    }

    let kernel_path = Path::new("assets/vmlinuz");
    let initrd_path = Path::new("assets/initramfs.img");

    if kernel_path.exists() && initrd_path.exists() {
        println!("  {} Micro-VM Image: {}", "[OK]".green().bold(), "Ready (assets/vmlinuz + initramfs.img)");
    } else {
        println!("  {} Micro-VM Image: {}", "[MISSING]".yellow().bold(), "Run 'ebox init' to download");
    }

    println!("\n{}", "[+] Diagnostics complete.".cyan());
    Ok(())
}

fn build_payload_tar(target_file: &Path, dest_tar: &Path) -> Result<()> {
    let file_name = target_file
        .file_name()
        .context("Invalid file name")?
        .to_string_lossy();

    let raw_content = fs::read(target_file)?;
    let content = if file_name.ends_with(".sh") || file_name.ends_with(".py") {
        String::from_utf8_lossy(&raw_content)
            .replace("\r\n", "\n")
            .into_bytes()
    } else {
        raw_content
    };

    let mut tar_data = Vec::new();
    append_tar_entry(&mut tar_data, &file_name, &content, 0o755)?;

    if Path::new("guest/init_monitor.sh").exists() {
        let monitor_raw = fs::read_to_string("guest/init_monitor.sh")?;
        let monitor_clean = monitor_raw.replace("\r\n", "\n");
        append_tar_entry(&mut tar_data, ".ebox_monitor.sh", monitor_clean.as_bytes(), 0o755)?;
    }

    tar_data.extend_from_slice(&[0u8; 1024]);
    while tar_data.len() % 4096 != 0 {
        tar_data.push(0);
    }

    fs::write(dest_tar, tar_data)?;
    Ok(())
}

fn append_tar_entry(buf: &mut Vec<u8>, name: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let len = name_bytes.len().min(99);
    header[..len].copy_from_slice(&name_bytes[..len]);

    write!(&mut header[100..108], "{:07o}\0", mode)?;
    write!(&mut header[108..116], "{:07o}\0", 0)?;
    write!(&mut header[116..124], "{:07o}\0", 0)?;
    write!(&mut header[124..136], "{:011o}\0", data.len())?;
    write!(&mut header[136..148], "{:011o}\0", 0)?;
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    write!(&mut header[148..155], "{:06o}\0", checksum)?;

    buf.extend_from_slice(&header);
    buf.extend_from_slice(data);

    let padding = (512 - (data.len() % 512)) % 512;
    buf.extend(std::iter::repeat(0u8).take(padding));
    Ok(())
}

fn run_sandbox(file: PathBuf, net: String, memory: u32) -> Result<()> {
    let qemu_bin = find_qemu().context("QEMU is not installed. Run 'ebox doctor' for details.")?;

    let kernel_path = Path::new("assets/vmlinuz");
    let initrd_path = Path::new("assets/initramfs.img");
    if !kernel_path.exists() || !initrd_path.exists() {
        anyhow::bail!("Micro-VM assets missing. Run 'ebox init' first.");
    }

    if !file.exists() {
        anyhow::bail!("Target file does not exist: {}", file.display());
    }

    let abs_file = fs::canonicalize(&file)?;
    let temp_tar = std::env::temp_dir().join(format!("ebox_payload_{}.tar", std::process::id()));
    build_payload_tar(&abs_file, &temp_tar)?;

    println!("{}", "==================================================".dimmed());
    println!("{}", " EPHEMERALBOX // ISOLATED EXECUTION ENVIRONMENT".cyan().bold());
    println!("{}", "==================================================".dimmed());
    println!("  Target File : {}", abs_file.display().to_string().white().bold());
    println!("  Memory      : {} MB (Ephemeral RAM-disk)", memory);
    println!(
        "  Network     : {}",
        if net == "none" {
            "AIR-GAPPED (Disabled)".green()
        } else {
            "MONITORED (User-mode NAT)".yellow()
        }
    );
    println!("{}", "==================================================\n".dimmed());

    println!("{}", "[*] Booting disposable micro-VM & streaming telemetry...\n".cyan());

    let boot_cmd = "console=ttyS0 quiet panic=-1 rdinit=/bin/busybox -- sh -c /bin/busybox${IFS}mkdir${IFS}-p${IFS}/bin${IFS}/sbin${IFS}/usr/bin${IFS}/usr/sbin${IFS}/proc${IFS}/sys${IFS}/dev${IFS}/mnt;/bin/busybox${IFS}--install${IFS}-s;export${IFS}PATH=/bin:/sbin:/usr/bin:/usr/sbin;mount${IFS}-t${IFS}proc${IFS}proc${IFS}/proc;mount${IFS}-t${IFS}sysfs${IFS}sysfs${IFS}/sys;mount${IFS}-t${IFS}devtmpfs${IFS}devtmpfs${IFS}/dev;modprobe${IFS}virtio_pci;modprobe${IFS}virtio_blk;sleep${IFS}1;tar${IFS}-xf${IFS}/dev/vda${IFS}-C${IFS}/mnt;exec${IFS}/bin/sh${IFS}/mnt/.ebox_monitor.sh";

    let mut cmd = Command::new(&qemu_bin);
    cmd.arg("-m")
        .arg(memory.to_string())
        .arg("-kernel")
        .arg(kernel_path)
        .arg("-initrd")
        .arg(initrd_path)
        .arg("-append")
        .arg(boot_cmd)
        .arg("-drive")
        .arg(format!("file={},format=raw,if=virtio,readonly=on", temp_tar.display()))
        .arg("-nographic")
        .arg("-no-reboot");

    if net == "none" {
        cmd.arg("-nic").arg("none");
    } else {
        cmd.arg("-nic").arg("user,model=virtio-net-pci");
    }

    cmd.stdout(Stdio::piped()).stderr(Stdio::null());

    let mut child = cmd.spawn().context("Failed to spawn QEMU process")?;
    let stdout = child.stdout.take().context("Failed to capture VM console")?;
    let reader = BufReader::new(stdout);
    let mut seen_net: HashSet<String> = HashSet::new();

    for line in reader.lines() {
        if let Ok(text) = line {
            let clean = text.trim();
            if clean.is_empty()
                || clean.contains("[EBOX_READY]")
                || clean.starts_with("SeaBIOS")
                || clean.contains("reboot: Power down")
            {
                continue;
            }

            if clean.contains("[TELEMETRY][PROC]") {
                println!(
                    "  {} {}",
                    "[PROC]".blue().bold(),
                    clean.replace("[TELEMETRY][PROC]", "").trim()
                );
            } else if clean.contains("[TELEMETRY][NET]") {
                let raw = clean.replace("[TELEMETRY][NET]", "").trim().to_string();
                let parts: Vec<&str> = raw.split_whitespace().collect();
                if parts.len() == 3 {
                    let formatted = format!(
                        "{} {} -> {}",
                        parts[0],
                        decode_hex_addr(parts[1]),
                        decode_hex_addr(parts[2])
                    );
                    if seen_net.insert(formatted.clone()) {
                        println!("  {} {}", "[NET ]".yellow().bold(), formatted);
                    }
                }
            } else if clean.contains("[TELEMETRY][FS_CREATED]") {
                println!(
                    "  {} {}",
                    "[FILE]".magenta().bold(),
                    clean.replace("[TELEMETRY][FS_CREATED]", "").trim()
                );
            } else if clean.contains("[TELEMETRY][BOOT]")
                || clean.contains("[TELEMETRY][EXEC]")
                || clean.contains("[TELEMETRY][DONE]")
            {
                println!(
                    "  {} {}",
                    "[SYS ]".cyan().bold(),
                    clean.replace("[TELEMETRY]", "").trim()
                );
            } else {
                println!("  {}", clean.white());
            }
        }
    }

    let _ = child.wait();
    let _ = fs::remove_file(&temp_tar);

    println!("\n{}", "[+] Micro-VM destroyed. Host system untouched.".green().bold());
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => run_init()?,
        Commands::Doctor => run_doctor()?,
        Commands::Run { file, net, memory } => run_sandbox(file, net, memory)?,
    }

    Ok(())
}