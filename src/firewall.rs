use std::{
    collections::HashSet,
    io::Write,
    process::{Command, Stdio},
};

const INPUT: &str = "NLIM_IN";
const OUTPUT: &str = "NLIM_OUT";
const FORWARD: &str = "NLIM_FWD";
const CHAINS: [&str; 3] = [INPUT, OUTPUT, FORWARD];
const OPEN_LEASE_SECONDS: u32 = 75;

struct Family {
    name: &'static str,
    ipset_family: &'static str,
    open_set: &'static str,
    staging_set: &'static str,
    prefixes: [&'static str; 2],
    local: &'static [&'static str],
}

const FAMILIES: [Family; 2] = [
    Family {
        name: "ipv4",
        ipset_family: "inet",
        open_set: "nlim_allow4",
        staging_set: "nlim_stage4",
        prefixes: ["0.0.0.0/1", "128.0.0.0/1"],
        local: &[
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ],
    },
    Family {
        name: "ipv6",
        ipset_family: "inet6",
        open_set: "nlim_allow6",
        staging_set: "nlim_stage6",
        prefixes: ["::/1", "8000::/1"],
        local: &["fc00::/7", "fe80::/10", "ff02::/16"],
    },
];

type Rule<'a> = (&'a str, &'a str, &'a str, Vec<&'a str>);

fn rules(family: &Family) -> Vec<Rule<'_>> {
    let mut rules = Vec::new();
    for (chain, direction, set_direction, interface) in
        [(INPUT, "-s", "src", "-i"), (OUTPUT, "-d", "dst", "-o")]
    {
        rules.push((
            family.name,
            chain,
            "0",
            vec![
                "-m",
                "set",
                "--match-set",
                family.open_set,
                set_direction,
                "-j",
                "RETURN",
            ],
        ));
        rules.push((
            family.name,
            chain,
            "1",
            vec![interface, "lo", "-j", "RETURN"],
        ));
        for network in family.local {
            rules.push((
                family.name,
                chain,
                "2",
                vec![direction, network, "-j", "RETURN"],
            ));
        }
        if family.name == "ipv4" {
            rules.push((
                family.name,
                chain,
                "3",
                vec![
                    "-p",
                    "udp",
                    "-d",
                    "255.255.255.255/32",
                    "--sport",
                    "67:68",
                    "--dport",
                    "67:68",
                    "-j",
                    "RETURN",
                ],
            ));
        }
        rules.push((
            family.name,
            chain,
            "4",
            vec!["-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
        ));
        rules.push((family.name, chain, "5", vec!["-j", "DROP"]));
    }
    rules.push((family.name, FORWARD, "0", vec!["-j", INPUT]));
    rules.push((family.name, FORWARD, "1", vec!["-j", OUTPUT]));
    for (base, chain) in [("INPUT", INPUT), ("OUTPUT", OUTPUT), ("FORWARD", FORWARD)] {
        rules.push((family.name, base, "-1000", vec!["-j", chain]));
    }
    rules
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let result = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if result.status.success() {
        Ok(String::from_utf8_lossy(&result.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&result.stderr).trim()
        ))
    }
}

pub fn init_sets() -> Result<(), String> {
    for family in &FAMILIES {
        for set in [family.open_set, family.staging_set] {
            run(
                "/usr/sbin/ipset",
                &[
                    "-exist",
                    "create",
                    set,
                    "hash:net",
                    "family",
                    family.ipset_family,
                    "timeout",
                    "75",
                ],
            )?;
        }
    }
    Ok(())
}

pub fn set_lease(seconds: u32) -> Result<(), String> {
    let mut commands = String::new();
    for family in &FAMILIES {
        let live = family.open_set;
        let staging = family.staging_set;
        commands.push_str(&format!("flush {staging}\n"));
        if seconds > 0 {
            for prefix in family.prefixes {
                commands.push_str(&format!("add {staging} {prefix} timeout {seconds}\n"));
            }
        }
        commands.push_str(&format!("swap {staging} {live}\nflush {staging}\n"));
    }
    let mut child = Command::new("/usr/sbin/ipset")
        .arg("restore")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("ipset restore: {error}"))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(commands.as_bytes())
        .map_err(|error| format!("ipset restore: {error}"))?;
    let result = child
        .wait_with_output()
        .map_err(|error| format!("ipset restore: {error}"))?;
    if !result.status.success() {
        return Err(format!(
            "ipset restore: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ));
    }
    Ok(())
}

pub fn lease_seconds(block: bool, override_until: Option<i64>, now: i64) -> u32 {
    if block {
        return 0;
    }
    override_until.map_or(OPEN_LEASE_SECONDS, |until| {
        (until - now).clamp(0, i64::from(OPEN_LEASE_SECONDS)) as u32
    })
}

fn direct(permanent: bool, args: &[&str]) -> Result<String, String> {
    let mut command = vec!["--direct"];
    if permanent {
        command.insert(0, "--permanent");
    }
    command.extend_from_slice(args);
    run("/usr/bin/firewall-cmd", &command)
}

fn rule_args<'a>(rule: &'a Rule<'a>) -> Vec<&'a str> {
    let (family, chain, priority, match_args) = rule;
    let mut args = vec![*family, "filter", *chain, *priority];
    args.extend_from_slice(match_args);
    args
}

pub fn configure(armed: bool) -> Result<(), String> {
    for permanent in [true, false] {
        let chains = direct(permanent, &["--get-all-chains"])?;
        let chains: HashSet<_> = chains.lines().map(str::trim).collect();
        let installed = direct(permanent, &["--get-all-rules"])?;
        let installed: HashSet<_> = installed.lines().map(str::trim).collect();
        for family in &FAMILIES {
            let family_rules = rules(family);
            if armed {
                for chain in CHAINS {
                    if !chains.contains(format!("{} filter {chain}", family.name).as_str()) {
                        direct(permanent, &["--add-chain", family.name, "filter", chain])?;
                    }
                }
                for rule in &family_rules {
                    let args = rule_args(rule);
                    if !installed.contains(args.join(" ").as_str()) {
                        let mut command = vec!["--add-rule"];
                        command.extend(args);
                        direct(permanent, &command)?;
                    }
                }
            } else {
                for rule in family_rules.iter().rev() {
                    let args = rule_args(rule);
                    if installed.contains(args.join(" ").as_str()) {
                        let mut command = vec!["--remove-rule"];
                        command.extend(args);
                        direct(permanent, &command)?;
                    }
                }
                for chain in CHAINS.into_iter().rev() {
                    if chains.contains(format!("{} filter {chain}", family.name).as_str()) {
                        direct(permanent, &["--remove-chain", family.name, "filter", chain])?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn cleanup() -> Result<(), String> {
    configure(false)?;
    let sets = run("/usr/sbin/ipset", &["list", "-name"])?;
    for family in &FAMILIES {
        for set in [family.open_set, family.staging_set] {
            if sets.lines().any(|entry| entry == set) {
                run("/usr/sbin/ipset", &["destroy", set])?;
            }
        }
    }
    Ok(())
}
