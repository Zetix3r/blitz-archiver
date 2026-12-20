use anyhow::{bail, Result};
use blitz::filter::FilterId;
use blitz::pipeline::{self, ArchiveAuth, PackEncryption};
use blitz::sys::{self, PriorityMode};
use blitz::format_bytes;
use clap::{Parser, Subcommand};
use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::time::Instant;
use zeroize::Zeroize;

#[derive(Parser)]
#[command(name = "blitz", version, about = "BLITZ: szybki archiwizator plików (.blz)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Pakuje plik lub folder do archiwum .blz
    Pack {
        input: PathBuf,
        output: PathBuf,
        #[arg(short, long, default_value_t = 2)]
        level: u8,
        #[arg(short, long)]
        threads: Option<usize>,
        #[arg(short, long)]
        block_mb: Option<usize>,
        #[arg(long, conflicts_with = "turbo")]
        bg: bool,
        #[arg(long, conflicts_with = "bg")]
        turbo: bool,
        #[arg(short, long)]
        quiet: bool,
        #[arg(long)]
        no_filters: bool,
        #[arg(long)]
        no_dedup: bool,
        #[arg(long)]
        store: bool,
        /// Szyfruje archiwum hasłem (AES-256-GCM + Argon2id)
        #[arg(short = 'p', long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Wczytuje hasło z pierwszej linii standardowego wejścia (bezpieczne — nie widać go w argumentach procesu)
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
        /// Szyfruje również nazwy plików i strukturę archiwum (wymaga -p lub --password-stdin)
        #[arg(long)]
        encrypt_names: bool,
    },
    /// Rozpakowuje całe archiwum .blz do wskazanego folderu
    Unpack {
        archive: PathBuf,
        output_dir: PathBuf,
        #[arg(short, long)]
        threads: Option<usize>,
        #[arg(long, conflicts_with = "turbo")]
        bg: bool,
        #[arg(long, conflicts_with = "bg")]
        turbo: bool,
        #[arg(short, long)]
        quiet: bool,
        /// Hasło do zaszyfrowanego archiwum
        #[arg(short = 'p', long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Wczytuje hasło z pierwszej linii standardowego wejścia
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
    },
    /// Wyciąga błyskawicznie pojedynczy plik (lub pasujące pliki)
    Extract {
        archive: PathBuf,
        query: String,
        #[arg(default_value = ".")]
        output_dir: PathBuf,
        #[arg(short, long)]
        threads: Option<usize>,
        /// Hasło do zaszyfrowanego archiwum
        #[arg(short = 'p', long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Wczytuje hasło z pierwszej linii standardowego wejścia
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
    },
    /// Wyświetla zawartość archiwum z indeksu końcowego (< 1 ms)
    List {
        archive: PathBuf,
        /// Hasło (wymagane, jeśli archiwum ma zaszyfrowane nazwy plików)
        #[arg(short = 'p', long, conflicts_with = "password_stdin")]
        password: Option<String>,
        /// Wczytuje hasło z pierwszej linii standardowego wejścia
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
    },
}

const MAX_STDIN_PASSWORD_BYTES: u64 = 4096;

fn read_password_line(reader: &mut impl BufRead) -> Result<String> {
    let mut line = String::new();
    reader
        .take(MAX_STDIN_PASSWORD_BYTES + 1)
        .read_line(&mut line)?;
    if line.len() as u64 > MAX_STDIN_PASSWORD_BYTES {
        line.zeroize();
        bail!("Hasło na standardowym wejściu jest zbyt długie (limit 4096 B).");
    }
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    if line.is_empty() {
        bail!("Puste hasło na standardowym wejściu (--password-stdin).");
    }
    Ok(line)
}

fn resolve_password(password: Option<String>, password_stdin: bool) -> Result<Option<String>> {
    if password_stdin {
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        Ok(Some(read_password_line(&mut locked)?))
    } else {
        Ok(password)
    }
}

fn resolve_mode(bg: bool, turbo: bool) -> PriorityMode {
    if bg {
        PriorityMode::Background
    } else if turbo {
        PriorityMode::Turbo
    } else {
        PriorityMode::NormalZeroLag
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Pack {
            input,
            output,
            level,
            threads,
            block_mb,
            bg,
            turbo,
            quiet,
            no_filters,
            no_dedup,
            store,
            password,
            password_stdin,
            encrypt_names,
        } => {
            if encrypt_names && password.is_none() && !password_stdin {
                bail!("Opcja --encrypt-names wymaga podania hasła (-p / --password lub --password-stdin).");
            }
            let mode = resolve_mode(bg, turbo);
            sys::apply_process_priority(mode);
            let threads = threads
                .unwrap_or_else(|| mode.default_threads(sys::hw_threads()))
                .max(1);
            let block_size_opt = block_mb.map(|mb| mb.clamp(1, 256) * 1024 * 1024);
            let level = level.clamp(1, 4);

            let mut password = resolve_password(password, password_stdin)?;
            let enc = password.as_deref().map(|pw| PackEncryption {
                password: pw,
                encrypt_names,
            });

            let start = Instant::now();
            let res = pipeline::pack(
                &input,
                &output,
                block_size_opt,
                threads,
                level,
                !no_filters,
                !no_dedup,
                store,
                !quiet,
                enc,
            );
            if let Some(ref mut pw) = password {
                pw.zeroize();
            }
            let stats = res?;
            let secs = start.elapsed().as_secs_f64();

            let pct = if stats.raw_bytes > 0 {
                (stats.archive_bytes as f64 / stats.raw_bytes as f64) * 100.0
            } else {
                100.0
            };
            let mb_s = if secs > 0.0 {
                (stats.raw_bytes as f64 / (1024.0 * 1024.0)) / secs
            } else {
                0.0
            };

            let mut active_filters = Vec::new();
            for (idx, fid) in [
                (1usize, FilterId::BcjX86),
                (2, FilterId::Delta1),
                (3, FilterId::Shuffle2Delta),
                (4, FilterId::Shuffle4Delta),
                (5, FilterId::Shuffle4),
                (6, FilterId::BcjX86Smart),
            ] {
                if stats.filter_counts[idx] > 0 {
                    active_filters.push(format!("{}x{}", stats.filter_counts[idx], fid.name()));
                }
            }

            let enc_tag = if stats.encrypted_names {
                " | AES-256-GCM + ukryte nazwy"
            } else if stats.encrypted {
                " | AES-256-GCM"
            } else {
                ""
            };

            println!(
                "SPAKOWANO [L{} | {}MiB | {}{}]: {} plików ({} bloków) | {} -> {} ({:.1}%)",
                if store { 0 } else { level },
                stats.block_mb,
                mode.label(),
                enc_tag,
                stats.files,
                stats.blocks,
                format_bytes(stats.raw_bytes),
                format_bytes(stats.archive_bytes),
                pct
            );
            if stats.dedup_saved_bytes > 0 {
                let d_pct = (stats.dedup_saved_bytes as f64 / stats.raw_bytes.max(1) as f64) * 100.0;
                println!(
                    "DEDUP (FastCDC): usunięto {} duplikatów ({:.1}% wejścia | {} trafień)",
                    format_bytes(stats.dedup_saved_bytes),
                    d_pct,
                    stats.dedup_hits
                );
            }
            if !active_filters.is_empty() {
                println!("FILTRY AKTYWNE: {}", active_filters.join(", "));
            }
            println!(
                "CZAS: {:.3} s | PRĘDKOŚĆ: {:.1} MiB/s ({:.2} GiB/s) | Wątki: {}",
                secs,
                mb_s,
                mb_s / 1024.0,
                threads
            );
        }
        Commands::Unpack {
            archive,
            output_dir,
            threads,
            bg,
            turbo,
            quiet,
            password,
            password_stdin,
        } => {
            let mode = resolve_mode(bg, turbo);
            sys::apply_process_priority(mode);
            let threads = threads
                .unwrap_or_else(|| mode.default_threads(sys::hw_threads()))
                .max(1);
            let mut password = resolve_password(password, password_stdin)?;
            let auth = match password.as_deref() {
                Some(pw) => ArchiveAuth::Password(pw),
                None => ArchiveAuth::None,
            };

            let start = Instant::now();
            let res = pipeline::unpack(&archive, &output_dir, threads, !quiet, auth);
            let had_pw = password.is_some();
            if let Some(ref mut pw) = password {
                pw.zeroize();
            }
            let stats = res?;
            let secs = start.elapsed().as_secs_f64();
            let mb_s = if secs > 0.0 {
                (stats.restored_bytes as f64 / (1024.0 * 1024.0)) / secs
            } else {
                0.0
            };

            let auth_tag = if had_pw {
                "AES-256-GCM OK"
            } else {
                "XXH3 OK"
            };
            println!(
                "ROZPAKOWANO [{}]: {} plików ({} bloków, {}) | {}",
                mode.label(),
                stats.files,
                stats.blocks,
                format_bytes(stats.restored_bytes),
                auth_tag
            );
            println!(
                "CZAS: {:.3} s | PRĘDKOŚĆ: {:.1} MiB/s ({:.2} GiB/s) | Wątki: {}",
                secs,
                mb_s,
                mb_s / 1024.0,
                threads
            );
        }
        Commands::Extract {
            archive,
            query,
            output_dir,
            threads,
            password,
            password_stdin,
        } => {
            let mode = PriorityMode::NormalZeroLag;
            sys::apply_process_priority(mode);
            let threads = threads
                .unwrap_or_else(|| mode.default_threads(sys::hw_threads()))
                .max(1);
            let mut password = resolve_password(password, password_stdin)?;
            let auth = match password.as_deref() {
                Some(pw) => ArchiveAuth::Password(pw),
                None => ArchiveAuth::None,
            };

            let start = Instant::now();
            let res = pipeline::extract(&archive, &query, &output_dir, threads, auth);
            let had_pw = password.is_some();
            if let Some(ref mut pw) = password {
                pw.zeroize();
            }
            let stats = res?;
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let auth_tag = if had_pw {
                "AES-256-GCM OK"
            } else {
                "XXH3 OK"
            };
            println!(
                "WYCIĄGNIĘTO: {} plik(ów) ({}) w {:.1} ms | Odczytano tylko {}/{} bloków | {}",
                stats.matched_files,
                format_bytes(stats.restored_bytes),
                ms,
                stats.blocks_read,
                stats.total_blocks,
                auth_tag
            );
        }
        Commands::List {
            archive,
            password,
            password_stdin,
        } => {
            let mut password = resolve_password(password, password_stdin)?;
            let auth = match password.as_deref() {
                Some(pw) => ArchiveAuth::Password(pw),
                None => ArchiveAuth::None,
            };
            let start = Instant::now();
            let res = pipeline::read_archive_index(&archive, auth);
            if let Some(ref mut pw) = password {
                pw.zeroize();
            }
            let (meta, index, _) = res?;
            let enc_label = if meta.header.has_encrypted_index() {
                " | AES-256-GCM (ukryte nazwy)"
            } else if meta.header.is_encrypted() {
                " | AES-256-GCM"
            } else {
                ""
            };
            println!(
                "Archiwum BLZ v{}{} | Blok: {} | Bloki: {} | Wpisy: {} (odczyt indeksu: {:.2} ms)",
                meta.header.version,
                enc_label,
                format_bytes(meta.header.block_size as u64),
                index.blocks.len(),
                index.files.len(),
                start.elapsed().as_secs_f64() * 1000.0
            );
            for f in index.files.iter().take(50) {
                println!("{:>12}  {}", format_bytes(f.file_size), f.path);
            }
            if index.files.len() > 50 {
                println!("... oraz {} więcej wpisów", index.files.len() - 50);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_password_line_handles_crlf_spaces_unicode_and_rejects_empty_or_oversized() {
        let mut r1 = Cursor::new("  TajneHasło_Zażółć!  \r\nDrugaLinia\r\n");
        assert_eq!(read_password_line(&mut r1).unwrap(), "  TajneHasło_Zażółć!  ");

        let mut r2 = Cursor::new("SimplePass\n");
        assert_eq!(read_password_line(&mut r2).unwrap(), "SimplePass");

        let mut r3 = Cursor::new("NoNewlinePass");
        assert_eq!(read_password_line(&mut r3).unwrap(), "NoNewlinePass");

        let mut r_empty = Cursor::new("\r\n");
        assert!(read_password_line(&mut r_empty).is_err());

        let mut r_eof = Cursor::new("");
        assert!(read_password_line(&mut r_eof).is_err());

        let huge = "A".repeat(MAX_STDIN_PASSWORD_BYTES as usize + 10);
        let mut r_huge = Cursor::new(huge);
        assert!(read_password_line(&mut r_huge).is_err());
    }
}
