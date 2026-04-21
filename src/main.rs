use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, ValueEnum};
use serde::Deserialize;

const MAX_SYNC_BYTES: u64 = 10 * 1024 * 1024;
const API_KEY_ENV: &str = "ATTACHMENTAV_API_KEY";
const REGION_ENV: &str = "ATTACHMENTAV_REGION";
const HTTP_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Region {
    Eu,
    Us,
    Canada,
    India,
}

impl Region {
    fn base_url(self) -> &'static str {
        match self {
            Region::Eu => "https://eu.developer.attachmentav.com/v1",
            Region::Us => "https://us.developer.attachmentav.com/v1",
            Region::Canada => "https://canada.developer.attachmentav.com/v1",
            Region::India => "https://india.developer.attachmentav.com/v1",
        }
    }

    fn parse(s: &str) -> Option<Region> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eu" => Some(Region::Eu),
            "us" => Some(Region::Us),
            "canada" | "ca" => Some(Region::Canada),
            "india" | "in" => Some(Region::India),
            _ => None,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "attachmentav",
    version,
    about = "Scan a file for malware using the attachmentAV API",
    long_about = "Reads a file (or stdin if no path is given) and submits it to \
        attachmentAV's synchronous scan endpoint. Exits 0 on clean, 1 on infected, \
        2 on error."
)]
struct Cli {
    /// File to scan. If omitted, read from stdin.
    file: Option<PathBuf>,

    /// Region to target. Overrides ATTACHMENTAV_REGION. Defaults to eu.
    #[arg(long, value_enum)]
    region: Option<Region>,

    /// Print the raw JSON API response instead of a human-readable line.
    #[arg(long)]
    json: bool,
}

#[derive(Deserialize, Debug)]
struct ScanResponse {
    status: String,
    finding: Option<String>,
    #[allow(dead_code)]
    size: Option<u64>,
    #[allow(dead_code)]
    realfiletype: Option<String>,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    let api_key = std::env::var(API_KEY_ENV).map_err(|_| anyhow!("{API_KEY_ENV} is not set"))?;
    if api_key.trim().is_empty() {
        bail!("{API_KEY_ENV} is empty");
    }

    let region = resolve_region(cli.region)?;
    let bytes = match cli.file.as_deref() {
        Some(path) => read_from_file(path)?,
        None => read_from_reader(&mut std::io::stdin().lock())?,
    };

    let client = reqwest::blocking::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .build()
        .context("failed to build HTTP client")?;

    let (body, parsed) = scan(&client, region.base_url(), &api_key, bytes)?;

    if cli.json {
        println!("{body}");
    } else {
        match parsed.status.as_str() {
            "clean" => println!("clean"),
            "infected" => {
                let finding = parsed.finding.as_deref().unwrap_or("unknown");
                println!("infected: {finding}");
            }
            other => println!("{other}"),
        }
    }

    Ok(ExitCode::from(match parsed.status.as_str() {
        "clean" => 0,
        "infected" => 1,
        _ => 2,
    }))
}

fn resolve_region(flag: Option<Region>) -> Result<Region> {
    if let Some(r) = flag {
        return Ok(r);
    }
    match std::env::var(REGION_ENV) {
        Ok(s) if !s.trim().is_empty() => {
            Region::parse(&s).ok_or_else(|| anyhow!("invalid {REGION_ENV} value: {s}"))
        }
        _ => Ok(Region::Eu),
    }
}

fn read_from_file(path: &Path) -> Result<Vec<u8>> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;
    if meta.len() > MAX_SYNC_BYTES {
        bail!(
            "{} is {} bytes; attachmentAV sync/binary accepts at most {} bytes (10 MB). \
             Large-file support is not implemented in this version.",
            path.display(),
            meta.len(),
            MAX_SYNC_BYTES
        );
    }
    if meta.len() == 0 {
        bail!("{} is empty", path.display());
    }
    let mut f =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_from_reader<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if (buf.len() as u64) + (n as u64) > MAX_SYNC_BYTES {
            bail!(
                "input exceeds {} bytes (10 MB); attachmentAV sync/binary accepts at most 10 MB. \
                 Large-file support is not implemented in this version.",
                MAX_SYNC_BYTES
            );
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    if buf.is_empty() {
        bail!("input produced no bytes");
    }
    Ok(buf)
}

fn scan(
    client: &reqwest::blocking::Client,
    base_url: &str,
    api_key: &str,
    bytes: Vec<u8>,
) -> Result<(String, ScanResponse)> {
    let url = format!("{base_url}/scan/sync/binary");
    let resp = client
        .post(&url)
        .header("x-api-key", api_key)
        .header("content-type", "application/octet-stream")
        .body(bytes)
        .send()
        .context("failed to call attachmentAV API")?;

    let status_code = resp.status();
    let body = resp.text().context("failed to read response body")?;

    if !status_code.is_success() {
        bail!("API returned HTTP {status_code}: {body}");
    }

    let parsed: ScanResponse =
        serde_json::from_str(&body).with_context(|| format!("failed to parse response: {body}"))?;
    Ok((body, parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn blocking_client() -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    #[test]
    fn happy_path_with_file() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("POST", "/scan/sync/binary")
            .match_header("x-api-key", "test-key")
            .match_header("content-type", "application/octet-stream")
            .match_body("hello file")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"status":"clean","size":10,"realfiletype":"txt"}"#)
            .create();

        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.write_all(b"hello file").unwrap();
        tmp.flush().unwrap();

        let bytes = read_from_file(tmp.path()).unwrap();
        let (body, parsed) = scan(&blocking_client(), &server.url(), "test-key", bytes).unwrap();

        mock.assert();
        assert_eq!(parsed.status, "clean");
        assert!(parsed.finding.is_none());
        assert!(body.contains("\"status\":\"clean\""));
    }

    #[test]
    fn happy_path_with_reader() {
        let mut server = mockito::Server::new();
        let mock = server
            .mock("POST", "/scan/sync/binary")
            .match_header("x-api-key", "test-key")
            .match_body("hello stdin")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(r#"{"status":"infected","finding":"EICAR-AV-Test","size":11}"#)
            .create();

        let mut input: &[u8] = b"hello stdin";
        let bytes = read_from_reader(&mut input).unwrap();
        let (_body, parsed) = scan(&blocking_client(), &server.url(), "test-key", bytes).unwrap();

        mock.assert();
        assert_eq!(parsed.status, "infected");
        assert_eq!(parsed.finding.as_deref(), Some("EICAR-AV-Test"));
    }

    #[test]
    fn rejects_file_larger_than_10mb() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        tmp.as_file().set_len(MAX_SYNC_BYTES + 1).unwrap();

        let err = read_from_file(tmp.path()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("accepts at most"), "unexpected error: {msg}");
        assert!(msg.contains("10 MB"), "unexpected error: {msg}");
    }

    #[test]
    fn rejects_reader_larger_than_10mb() {
        let mut input = std::io::Read::take(std::io::repeat(0u8), MAX_SYNC_BYTES + 1);
        let err = read_from_reader(&mut input).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("exceeds"), "unexpected error: {msg}");
    }
}
