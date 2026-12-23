// ========================================================================================================================
// Copyright (C) 2026 Services-Conseils Linux Inc.
// Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
// ========================================================================================================================
//! nginx-log-scan: component of nginx-log-audit.sh (batch of investigations, lot_preparer).
//!
//! Reads each log file ONCE (archives included), several files at the same time, and writes the extracts that the investigations
//! need. It decides nothing: no score, no verdict, no ban. nginx-log-audit.sh keeps all the rules and works without it (awk).
//!
//! Plan (--plan FILE), one line per use of a file, fields separated by tabs, in the order the lines must be written:
//!   first    OUTPUT  FILE   lines whose first field is one of the addresses
//!   mention  OUTPUT  FILE   lines that contain one of the addresses as a whole word
//!   limit    OUTPUT  FILE   the same, "limiting requests" lines only (error.log)
//!   block    -       FILE   periode.sel (lines of the addresses) and bloc.tsv (requests per address of their /24 blocks)
//!   site     -       FILE   site.sel (lines of the addresses) and site.tsv (activity of the whole site in the period of each address)
//!   paths    OUTPUT  FILE   different pages answered with 200, without their query string, one per line (whole site)
//! With --split, the lines of each address are also written in par-ip/ADDRESS/OUTPUT (periode.sel and site.sel included): an investigation then
//! reads its own lines only. A missing file means no line.
//! The standard output has one line per OUTPUT: name, files read, lines read, lines kept.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;

const PROGRAM: &str = "nginx-log-scan";
const VERSION: &str = match option_env!("SCAN_VERSION") { Some(v) => v, None => "0.0.dev" };
/// SHA-256 of the sources this executable was built from (build.sh): a test compares it with the sources of the repository.
const SOURCE: &str = match option_env!("SCAN_SOURCE") { Some(v) => v, None => "unknown" };
const BUFFER: usize = 1 << 18;

// --- Fast hash (FNV-like by 8 bytes): the keys are short strings read from our own logs ---------------------------------
// The keys come from visitors, so the state starts from a random value of the process: the collisions cannot be prepared.
static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
struct Fast(u64);
impl Default for Fast {
    fn default() -> Self {
        Fast(*SEED.get_or_init(|| {
            use std::hash::BuildHasher;
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        }))
    }
}
impl Fast {
    fn mix(&mut self, v: u64) {
        let m = u128::from(self.0 ^ v) * 0x9E37_79B9_7F4A_7C15;
        self.0 = (m as u64) ^ ((m >> 64) as u64) ^ self.0.rotate_left(23);
    }
}
impl Hasher for Fast {
    fn write(&mut self, bytes: &[u8]) {
        let mut parts = bytes.chunks_exact(8);
        for p in &mut parts {
            self.mix(u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]));
        }
        let mut last = [0u8; 8];
        let rest = parts.remainder();
        last[..rest.len()].copy_from_slice(rest);
        self.mix(u64::from_le_bytes(last) ^ ((bytes.len() as u64) << 56));
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
type Build = BuildHasherDefault<Fast>;
type Map<K, V> = HashMap<K, V, Build>;

/// Gives a number to each different string.
#[derive(Default)]
struct Names {
    ids: Map<Box<[u8]>, u32>,
    list: Vec<Box<[u8]>>,
}
impl Names {
    fn id(&mut self, s: &[u8]) -> u32 {
        if let Some(&i) = self.ids.get(s) {
            return i;
        }
        let i = self.list.len() as u32;
        self.ids.insert(s.into(), i);
        self.list.push(s.into());
        i
    }
}

// --- Reading of one line, with the same field rules as awk --------------------------------------------------------------
fn blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}
/// Field N (from 1) of the line, as $N of awk; empty when it does not exist.
fn field(line: &[u8], n: usize) -> &[u8] {
    line.split(|&c| blank(c)).filter(|f| !f.is_empty()).nth(n - 1).unwrap_or(b"")
}
/// Number at the start of the text, as awk does for $9 + 0 ("404" -> 404, "-" -> 0).
fn number(s: &[u8]) -> u32 {
    s.iter().take_while(|c| c.is_ascii_digit()).take(9).fold(0, |n, c| n * 10 + u32::from(c - b'0'))
}
/// Date of the first "[23/Dec/2026:13:25:00" of the line as YYYYMMDDHHMMSS (a number: same order as the text).
fn stamp(line: &[u8]) -> Option<u64> {
    let mut from = 0;
    while let Some(p) = line[from..].iter().position(|&c| c == b'[') {
        let s = &line[from + p + 1..];
        if let Some(t) = stamp_at(s) {
            return Some(t);
        }
        from += p + 1;
    }
    None
}
fn stamp_at(s: &[u8]) -> Option<u64> {
    if s.len() < 20 || s[2] != b'/' || s[6] != b'/' || s[11] != b':' || s[14] != b':' || s[17] != b':' {
        return None;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u64> {
        s[r].iter().try_fold(0u64, |n, c| c.is_ascii_digit().then(|| n * 10 + u64::from(c - b'0')))
    };
    let month = match &s[3..6] {
        b"Jan" => 1, b"Feb" => 2, b"Mar" => 3, b"Apr" => 4, b"May" => 5, b"Jun" => 6,
        b"Jul" => 7, b"Aug" => 8, b"Sep" => 9, b"Oct" => 10, b"Nov" => 11, b"Dec" => 12,
        _ => return None,
    };
    Some((((((digits(7..11)? * 100 + month) * 100 + digits(0..2)?) * 100 + digits(12..14)?) * 100 + digits(15..17)?) * 100) + digits(18..20)?)
}
/// User-Agent: the 6th part of the line cut at the double quotes; empty when the line has fewer parts.
fn user_agent(line: &[u8]) -> &[u8] {
    line.split(|&c| c == b'"').nth(5).unwrap_or(b"")
}
/// Major version of the first "Chrome/N" of a User-Agent, 0 when there is none.
fn chrome(ua: &[u8]) -> u32 {
    let mut from = 0;
    while let Some(p) = find(&ua[from..], b"Chrome/") {
        let rest = &ua[from + p + 7..];
        if rest.first().is_some_and(u8::is_ascii_digit) {
            return number(rest);
        }
        from += p + 7;
    }
    0
}
fn find(text: &[u8], what: &[u8]) -> Option<usize> {
    text.windows(what.len()).position(|w| w == what)
}
fn has_env(url: &[u8]) -> bool {
    url.windows(5).any(|w| w[0] == b'/' && w.eq_ignore_ascii_case(b"/.env"))
}
/// "192.0.2." for "192.0.2.7" (only digits and dots, as the /24 check of nginx-log-audit.sh); None for the others.
fn block(ip: &[u8]) -> Option<&[u8]> {
    if ip.is_empty() || !ip.iter().all(|c| c.is_ascii_digit() || *c == b'.') {
        return None;
    }
    let end = ip.iter().rposition(|&c| c == b'.')? + 1;
    (end < ip.len()).then(|| &ip[..end])
}

// --- What is asked, and what one file gives -----------------------------------------------------------------------------
/// Parts of the line that can be an address.
fn words(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|c| !(c.is_ascii_hexdigit() || *c == b'.' || *c == b':'))
}
type Set = HashSet<Box<[u8]>, Build>;
struct Wanted {
    ips: Set,
    blocks: Set,
}
impl Wanted {
    /// Address found in this word of a line: the word itself, or without the dots and colons at its end.
    fn address<'a>(&self, w: &'a [u8]) -> Option<&'a [u8]> {
        if w.len() < 3 {
            return None;
        }
        if self.ips.contains(w) {
            return Some(w);
        }
        let end = w.iter().rposition(|c| *c != b'.' && *c != b':').map_or(0, |p| p + 1);
        (end < w.len() && self.ips.contains(&w[..end])).then(|| &w[..end])
    }
    /// One of the addresses is in the line, not inside a longer address (1.2.3.4 is not in 1.2.3.45).
    fn mentioned(&self, line: &[u8]) -> bool {
        words(line).any(|w| self.address(w).is_some())
    }
}
#[derive(Default, Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Uses {
    first: bool,
    mention: bool,
    limit: bool,
    block: bool,
    site: bool,
    paths: bool,
}
#[derive(Clone, Copy)]
struct Request {
    time: u64,
    ip: u32,
    ua: u32,
    code: u32,
}
#[derive(Default)]
struct Extract {
    lines: u64,
    kept_first: u64,
    first: Vec<u8>, // shared by first, block and site: the same lines
    kept_mention: u64,
    mention: Vec<u8>,
    kept_limit: u64,
    limit: Vec<u8>,
    blocks: Map<Box<[u8]>, (u64, u64)>,
    ips: Names,
    uas: Names,
    requests: Vec<Request>,
    paths: Names,
}
fn keep(out: &mut Vec<u8>, count: &mut u64, line: &[u8]) {
    out.extend_from_slice(line);
    out.push(b'\n');
    *count += 1;
}
impl Extract {
    fn line(&mut self, line: &[u8], uses: Uses, wanted: &Wanted) {
        self.lines += 1;
        if uses.first || uses.block || uses.site {
            let ip = field(line, 1);
            if wanted.ips.contains(ip) {
                keep(&mut self.first, &mut self.kept_first, line);
            }
            if uses.block && block(ip).is_some_and(|b| wanted.blocks.contains(b)) {
                let env = u64::from(has_env(field(line, 7)));
                if let Some(c) = self.blocks.get_mut(ip) {
                    c.0 += 1;
                    c.1 += env;
                } else {
                    self.blocks.insert(ip.into(), (1, env));
                }
            }
            if uses.site {
                if let Some(time) = stamp(line) {
                    let (ip, ua) = (self.ips.id(ip), self.uas.id(user_agent(line)));
                    self.requests.push(Request { time, ip, ua, code: number(field(line, 9)) });
                }
            }
        }
        if uses.paths && field(line, 9) == b"200" {
            self.paths.id(field(line, 7).split(|&c| c == b'?').next().unwrap_or(b""));
        }
        if uses.mention && wanted.mentioned(line) {
            keep(&mut self.mention, &mut self.kept_mention, line);
        }
        if uses.limit && find(line, b"limiting requests").is_some() && wanted.mentioned(line) {
            keep(&mut self.limit, &mut self.kept_limit, line);
        }
    }
}

// --- Reading of the files -----------------------------------------------------------------------------------------------
fn scan(mut input: impl Read, uses: Uses, wanted: &Wanted) -> io::Result<Extract> {
    let mut out = Extract::default();
    let mut buf = vec![0u8; BUFFER];
    let mut len = 0;
    loop {
        if len == buf.len() {
            buf.resize(buf.len() * 2, 0); // a line longer than the buffer
        }
        let n = match input.read(&mut buf[len..]) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        let end = len + n;
        let mut start = 0;
        let mut search = len;
        while let Some(p) = buf[search..end].iter().position(|&c| c == b'\n') {
            out.line(&buf[start..search + p], uses, wanted);
            start = search + p + 1;
            search = start;
        }
        buf.copy_within(start..end, 0);
        len = end - start;
    }
    if len > 0 {
        out.line(&buf[..len], uses, wanted); // last line without a line feed
    }
    Ok(out)
}
/// A file that disappeared or that cannot be read is left out, as in nginx-log-audit.sh; a damaged archive gives what it can.
/// Only a missing xzcat or zcat stops everything (nginx-log-audit.sh then reads the logs itself).
fn read_file(path: &str, uses: Uses, wanted: &Wanted) -> Result<Extract, String> {
    let tool = match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some("xz") => Some("xzcat"),
        Some("gz") => Some("zcat"),
        _ => None,
    };
    let file = match File::open(path) {
        Ok(f) if f.metadata().is_ok_and(|m| m.is_file()) => f,
        _ => {
            eprintln!("{PROGRAM}: {path}: not readable, left out");
            return Ok(Extract::default());
        }
    };
    let Some(tool) = tool else {
        return scan(file, uses, wanted).map_err(|e| format!("{path}: {e}"));
    };
    // The archive is given on the standard input: its name is never read as an option.
    let mut child = Command::new(tool)
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{tool}: {e}"))?;
    let pipe = child.stdout.take().ok_or_else(|| format!("{tool}: no output"))?;
    let out = scan(pipe, uses, wanted).map_err(|e| format!("{path}: {e}"));
    if !child.wait().is_ok_and(|s| s.success()) {
        eprintln!("{PROGRAM}: {path}: damaged archive, read partly");
    }
    out
}

// --- Results ------------------------------------------------------------------------------------------------------------
struct Plan {
    files: Vec<(String, Uses)>,
    outputs: Vec<(String, String, Vec<usize>)>, // kind, output, files in order (a file can come twice)
}
fn read_plan(text: &str) -> Result<Plan, String> {
    let mut plan = Plan { files: Vec::new(), outputs: Vec::new() };
    let mut known: HashMap<String, usize> = HashMap::new();
    for l in text.lines().filter(|l| !l.is_empty()) {
        let mut p = l.splitn(3, '\t');
        let (Some(kind), Some(output), Some(file)) = (p.next(), p.next(), p.next()) else {
            return Err(format!("plan: line not understood: {l}"));
        };
        if output.contains('/') || output.starts_with("..") {
            return Err(format!("plan: output outside the folder: {output}"));
        }
        let i = *known.entry(file.to_string()).or_insert_with(|| {
            plan.files.push((file.to_string(), Uses::default()));
            plan.files.len() - 1
        });
        let u = &mut plan.files[i].1;
        match kind {
            "first" => u.first = true,
            "mention" => u.mention = true,
            "limit" => u.limit = true,
            "block" => u.block = true,
            "site" => u.site = true,
            "paths" => u.paths = true,
            _ => return Err(format!("plan: unknown kind: {kind}")),
        }
        match plan.outputs.iter_mut().find(|o| o.0 == kind && o.1 == output) {
            Some(o) => o.2.push(i),
            None => plan.outputs.push((kind.to_string(), output.to_string(), vec![i])),
        }
    }
    Ok(plan)
}
fn create(dir: &Path, name: &str) -> Result<BufWriter<File>, String> {
    File::create(dir.join(name)).map(BufWriter::new).map_err(|e| format!("{name}: {e}"))
}
fn write_blocks(dir: &Path, order: &[usize], extracts: &[Extract]) -> io::Result<()> {
    let mut total: Map<&[u8], (u64, u64)> = Map::default();
    for &i in order {
        for (ip, c) in &extracts[i].blocks {
            let t = total.entry(ip).or_default();
            t.0 += c.0;
            t.1 += c.1;
        }
    }
    let mut rows: Vec<_> = total.into_iter().collect();
    rows.sort_unstable();
    let mut out = BufWriter::new(File::create(dir.join("bloc.tsv"))?);
    for (ip, (n, env)) in rows {
        out.write_all(ip)?;
        writeln!(out, "\t{n}\t{env}")?;
    }
    out.flush()
}
/// site.tsv, one line per address seen on the site: address, other addresses with the same User-Agent in its period, their
/// requests, newest Chrome of the logs, 5xx and 429 of the whole site in this period.
fn write_site(dir: &Path, plan: &Plan, extracts: &[Extract], order: &[usize], wanted: &Wanted) -> io::Result<()> {
    struct Address {
        name: Box<[u8]>,
        start: u64,
        end: u64,
        agents: Map<Box<[u8]>, u64>,
    }
    // Period of each address: first and last request of the "block" files (site and catch-all sensor), as periode_activite
    let mut period: Map<&[u8], (u64, u64)> = Map::default();
    for (_, _, files) in plan.outputs.iter().filter(|o| o.0 == "block") {
        for &i in files {
            for l in extracts[i].first.split(|&c| c == b'\n') {
                if let Some(t) = stamp(l) {
                    let p = period.entry(field(l, 1)).or_insert((t, t));
                    p.0 = p.0.min(t);
                    p.1 = p.1.max(t);
                }
            }
        }
    }
    let mut addresses: Vec<Address> = Vec::new();
    let mut agents_of: Map<&[u8], Map<Box<[u8]>, u64>> = Map::default();
    for &i in order {
        for l in extracts[i].first.split(|&c| c == b'\n').filter(|l| stamp(l).is_some()) {
            *agents_of.entry(field(l, 1)).or_default().entry(user_agent(l).into()).or_default() += 1;
        }
    }
    for ip in &wanted.ips {
        let Some(&(start, end)) = period.get(&ip[..]) else { continue };
        if let Some(agents) = agents_of.remove(&ip[..]) {
            addresses.push(Address { name: ip.clone(), start, end, agents });
        }
    }
    addresses.sort_by(|a, b| a.name.cmp(&b.name));
    let newest = order.iter().flat_map(|&i| &extracts[i].uas.list).map(|u| chrome(u)).max().unwrap_or(0);
    let mut out = BufWriter::new(File::create(dir.join("site.tsv"))?);
    for a in &addresses {
        // Most frequent User-Agent; equal counts: first in the order of the bytes, as indices_calcul
        let Some(best) = a.agents.iter().max_by(|x, y| x.1.cmp(y.1).then(y.0.cmp(x.0))).map(|x| x.0) else { continue };
        let mut others: HashSet<&[u8], Build> = HashSet::default();
        let (mut requests, mut n5, mut n429) = (0u64, 0u64, 0u64);
        for &i in order {
            let e = &extracts[i];
            let ua = e.uas.ids.get(best).copied();
            let own = e.ips.ids.get(&a.name).copied();
            let mut seen = vec![false; e.ips.list.len()];
            for r in e.requests.iter().filter(|r| r.time >= a.start && r.time <= a.end) {
                if r.code >= 500 {
                    n5 += 1;
                } else if r.code == 429 {
                    n429 += 1;
                }
                if Some(r.ua) == ua && Some(r.ip) != own {
                    requests += 1;
                    seen[r.ip as usize] = true;
                }
            }
            others.extend(seen.iter().zip(&e.ips.list).filter(|(s, _)| **s).map(|(_, ip)| &ip[..]));
        }
        out.write_all(&a.name)?;
        writeln!(out, "\t{}\t{requests}\t{newest}\t{n5}\t{n429}", others.len())?;
    }
    out.flush()
}

/// par-ip/ADDRESS/NAME for each address that has lines in this output.
fn write_split(dir: &Path, name: &str, by_field: bool, texts: &[&Vec<u8>], wanted: &Wanted) -> io::Result<()> {
    let mut parts: Map<&[u8], Vec<u8>> = Map::default();
    for line in texts.iter().flat_map(|t| t.split_inclusive(|&c| c == b'\n')) {
        let bare = line.strip_suffix(b"\n").unwrap_or(line);
        if by_field {
            parts.entry(field(bare, 1)).or_default().extend_from_slice(line);
            continue;
        }
        let mut seen: Vec<&[u8]> = Vec::new();
        for ip in words(bare).filter_map(|w| wanted.address(w)) {
            if !seen.contains(&ip) {
                seen.push(ip);
                parts.entry(ip).or_default().extend_from_slice(line);
            }
        }
    }
    for (ip, text) in parts {
        let folder = dir.join("par-ip").join(String::from_utf8_lossy(ip).as_ref());
        fs::create_dir_all(&folder)?;
        fs::write(folder.join(name), text)?;
    }
    Ok(())
}

fn run(plan_file: &str, addresses: &str, dir: &Path, jobs: usize, split: bool) -> Result<(), String> {
    let text = |f: &str| fs::read_to_string(f).map_err(|e| format!("{f}: {e}"));
    let plan = read_plan(&text(plan_file)?)?;
    let ips: Set = text(addresses)?.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.as_bytes().into()).collect();
    // An address becomes the name of a folder.
    if ips.iter().any(|ip| ip[0] == b'.' || !ip.iter().all(|c| c.is_ascii_hexdigit() || *c == b'.' || *c == b':')) {
        return Err("addresses: something else than an address".into());
    }
    if ips.is_empty() {
        return Err("no address".into());
    }
    let blocks: Set = ips.iter().filter_map(|ip| block(ip)).map(Into::into).collect();
    let wanted = Wanted { ips, blocks };

    // Largest files first: the threads end at about the same time.
    let mut queue: Vec<usize> = (0..plan.files.len()).collect();
    queue.sort_by_key(|&i| std::cmp::Reverse(fs::metadata(&plan.files[i].0).map_or(0, |m| {
        let packed = plan.files[i].0.ends_with(".xz") || plan.files[i].0.ends_with(".gz");
        m.len() * if packed { 12 } else { 1 }
    })));
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Extract>>> = Mutex::new((0..plan.files.len()).map(|_| None).collect());
    let failure: Mutex<Option<String>> = Mutex::new(None);
    thread::scope(|s| {
        for _ in 0..jobs.min(queue.len()) {
            s.spawn(|| {
                while let Some(&i) = queue.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let (path, uses) = &plan.files[i];
                    match read_file(path, *uses, &wanted) {
                        Ok(e) => results.lock().unwrap()[i] = Some(e),
                        Err(e) => {
                            *failure.lock().unwrap() = Some(e);
                            next.store(queue.len(), Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    if let Some(e) = failure.into_inner().unwrap() {
        return Err(e);
    }
    let extracts: Vec<Extract> = results.into_inner().unwrap().into_iter().map(Option::unwrap_or_default).collect();

    if split {
        fs::create_dir_all(dir.join("par-ip")).map_err(|e| format!("par-ip: {e}"))?;
    }
    let mut report = String::new();
    for (kind, output, order) in &plan.outputs {
        let name = match kind.as_str() {
            "block" => "periode.sel",
            "site" => "site.sel",
            _ => output,
        };
        let mut out = create(dir, name)?;
        let (mut lines, mut kept) = (0, 0);
        if kind == "paths" {
            let all: HashSet<&[u8], Build> = order.iter().flat_map(|&i| &extracts[i].paths.list).map(|p| &p[..]).collect();
            for p in &all {
                out.write_all(p).and_then(|()| out.write_all(b"\n")).map_err(|e| format!("{name}: {e}"))?;
            }
            out.flush().map_err(|e| format!("{name}: {e}"))?;
            let n: u64 = order.iter().map(|&i| extracts[i].lines).sum();
            report.push_str(&format!("{name}\t{}\t{n}\t{}\n", order.len(), all.len()));
            continue;
        }
        let mut texts = Vec::new();
        for &i in order {
            let e = &extracts[i];
            let (text, n) = match kind.as_str() {
                "mention" => (&e.mention, e.kept_mention),
                "limit" => (&e.limit, e.kept_limit),
                _ => (&e.first, e.kept_first),
            };
            texts.push(text);
            out.write_all(text).map_err(|e| format!("{name}: {e}"))?;
            lines += e.lines;
            kept += n;
        }
        out.flush().map_err(|e| format!("{name}: {e}"))?;
        if split {
            write_split(dir, name, !matches!(kind.as_str(), "mention" | "limit"), &texts, &wanted).map_err(|e| format!("par-ip: {e}"))?;
        }
        match kind.as_str() {
            "block" => write_blocks(dir, order, &extracts).map_err(|e| format!("bloc.tsv: {e}"))?,
            "site" => write_site(dir, &plan, &extracts, order, &wanted).map_err(|e| format!("site.tsv: {e}"))?,
            _ => {}
        }
        report.push_str(&format!("{name}\t{}\t{lines}\t{kept}\n", order.len()));
    }
    io::stdout().write_all(report.as_bytes()).map_err(|e| e.to_string())
}

const HELP: &str = "Component of nginx-log-audit.sh: reads the nginx logs once, in parallel. Not meant to be run by hand.

  --addresses FILE   addresses to look for, one per line
  -h, --help         this help
  --jobs N           files read at the same time (default 2)
  --output DIR       folder of the extracts
  --plan FILE        files to read and extracts to write
  --split            also one folder per address (par-ip/)
  --version          version, and SHA-256 of the sources
";

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut plan, mut addresses, mut dir, mut jobs) = (None, None, None, 2usize);
    let (mut problem, mut split) = (None, false);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--version" => {
                println!("{PROGRAM} {VERSION} source={SOURCE}");
                return;
            }
            "-h" | "--help" => {
                print!("{PROGRAM} {VERSION}\n{HELP}");
                return;
            }
            "--split" => split = true,
            "--plan" => plan = args.next(),
            "--addresses" => addresses = args.next(),
            "--output" => dir = args.next(),
            "--jobs" => match args.next().and_then(|n| n.parse().ok()).filter(|n| (1..=64).contains(n)) {
                Some(n) => jobs = n,
                None => problem = Some("--jobs expects a number from 1 to 64".to_string()),
            },
            _ => problem = Some(format!("unknown option: {a}")),
        }
    }
    let result = match (problem, plan, addresses, dir) {
        (Some(p), ..) => Err(p),
        (None, Some(p), Some(a), Some(d)) => run(&p, &a, Path::new(&d), jobs, split),
        _ => Err("--plan, --addresses and --output are required (see --help)".into()),
    };
    if let Err(e) = result {
        eprintln!("{PROGRAM}: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const L: &[u8] = br#"192.0.2.7 - - [23/Dec/2026:13:25:01 -0500] "GET /x/.ENV HTTP/1.1" 404 12 "-" "Mozilla Chrome/x Chrome/143.0" us=-"#;

    fn wanted(ips: &[&str]) -> Wanted {
        Wanted {
            ips: ips.iter().map(|i| i.as_bytes().into()).collect(),
            blocks: ips.iter().filter_map(|i| block(i.as_bytes())).map(Into::into).collect(),
        }
    }
    #[test]
    fn fields_as_awk() {
        assert_eq!(field(L, 1), b"192.0.2.7");
        assert_eq!(field(L, 9), b"404");
        assert_eq!(field(b"  a \t b", 2), b"b");
        assert_eq!(field(b"a", 9), b"");
        assert_eq!(number(b"404,"), 404);
        assert_eq!(number(b"-"), 0);
    }
    #[test]
    fn date_agent_and_env() {
        assert_eq!(stamp(L), Some(20_261_223_132_501));
        assert_eq!(stamp(br#"::1 - a[b [01/Jan/2026:00:00:00 -0500] "#), Some(20_260_101_000_000));
        assert_eq!(stamp(b"[01/Foo/2026:00:00:00"), None);
        assert_eq!(stamp(b"[01/Jan"), None);
        assert_eq!(chrome(user_agent(L)), 143);
        assert_eq!(user_agent(b"no quote"), b"");
        assert!(has_env(field(L, 7)));
    }
    #[test]
    fn whole_address_only() {
        let w = wanted(&["1.2.3.4", "2001:db8::1"]);
        assert!(w.mentioned(b"[sshd] Ban 1.2.3.4"));
        assert!(w.mentioned(b"client: 1.2.3.4, server"));
        assert!(w.mentioned(b"from 2001:db8::1: refused"));
        assert!(!w.mentioned(b"Ban 1.2.3.45"));
        assert!(!w.mentioned(b"Ban 11.2.3.4"));
        assert_eq!(block(b"1.2.3.4"), Some(&b"1.2.3."[..]));
        assert_eq!(block(b"2001:db8::1"), None);
    }
    #[test]
    fn lines_across_reads() {
        /// Gives the text three bytes at a time.
        struct Slow<'a>(&'a [u8]);
        impl Read for Slow<'_> {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                let n = self.0.len().min(3).min(b.len());
                b[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let text = [L, b"\n8.8.8.8 x\n", L].concat();
        let e = scan(Slow(&text), Uses { first: true, ..Uses::default() }, &wanted(&["192.0.2.7"])).unwrap();
        assert_eq!((e.lines, e.kept_first), (3, 2));
        assert_eq!(e.first, [L, b"\n", L, b"\n"].concat());
    }
    #[test]
    fn plan_checked() {
        assert!(read_plan("first\t../x\t/a").is_err());
        assert!(read_plan("other\tx\t/a").is_err());
        let p = read_plan("block\t-\t/a\nblock\t-\t/a\nsite\t-\t/a\n").unwrap();
        assert_eq!((p.files.len(), p.outputs[0].2.len()), (1, 2));
    }
}
