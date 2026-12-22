//! nftables as the AP's root helpers drive it: a script run by `nft -f -`,
//! one transaction, never through a shell, and the device lists of their
//! netdev chains.

use std::path::Path;

use crate::cmd;

/// Runs the nftables script `script` with the `nft` at `nft`.
pub fn run(nft: &Path, script: &str) -> Result<(), String> {
    cmd::run(nft, &["-f", "-"], script).map(drop)
}

/// `devs` as a chain's `devices = { … }` lists them; each a name
/// `crate::netdev` accepts, safe there as it is.
pub fn devices(devs: &[String]) -> String {
    let quoted: Vec<String> = devs.iter().map(|d| format!("\"{d}\"")).collect();
    quoted.join(", ")
}

/// The script that replaces the table `table` (`<family> <name>`) with
/// `body` (its chains), or removes it when `body` is empty, whether it
/// existed or not.
pub fn replace(table: &str, body: &str) -> String {
    let mut s = format!("table {table}\ndelete table {table}\n");
    if !body.is_empty() {
        s += &format!("table {table} {{\n{body}}}\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_is_replaced_or_removed_whether_it_existed_or_not() {
        assert_eq!(
            replace("netdev t", ""),
            "table netdev t\ndelete table netdev t\n"
        );
        assert_eq!(
            replace("netdev t", "\tchain c {\n\t}\n"),
            "table netdev t\ndelete table netdev t\ntable netdev t {\n\tchain c {\n\t}\n}\n"
        );
        assert_eq!(
            devices(&["wlan5".into(), "wlan6.42".into()]),
            "\"wlan5\", \"wlan6.42\""
        );
    }
}
