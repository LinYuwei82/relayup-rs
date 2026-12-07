use std::cmp::Ordering;

/// Compares dot-separated versions; numeric segments compare numerically and
/// non-numeric segments compare lexicographically.
pub fn compare_versions(left: &str, right: &str) -> Ordering {
    let left_parts: Vec<&str> = left.split('.').collect();
    let right_parts: Vec<&str> = right.split('.').collect();
    let count = left_parts.len().max(right_parts.len());
    for index in 0..count {
        let left_part = left_parts.get(index).copied().unwrap_or("0");
        let right_part = right_parts.get(index).copied().unwrap_or("0");
        let ordering = match (left_part.parse::<u64>(), right_part.parse::<u64>()) {
            (Ok(left_number), Ok(right_number)) => left_number.cmp(&right_number),
            _ => left_part.cmp(right_part),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

pub fn is_newer(
    candidate_version: &str,
    candidate_build: u64,
    current_version: &str,
    current_build: u64,
) -> bool {
    match candidate_build.cmp(&current_build) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            compare_versions(candidate_version, current_version) == Ordering::Greater
        }
    }
}

pub fn is_older(
    candidate_version: &str,
    candidate_build: u64,
    current_version: &str,
    current_build: u64,
) -> bool {
    match candidate_build.cmp(&current_build) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => compare_versions(candidate_version, current_version) == Ordering::Less,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_build_first() {
        assert!(is_newer("1.0.0", 2, "9.9.9", 1));
        assert!(!is_newer("9.9.9", 1, "1.0.0", 2));
    }

    #[test]
    fn compares_version_when_build_equal() {
        assert!(is_newer("1.2.0", 5, "1.1.9", 5));
        assert!(!is_newer("1.1.9", 5, "1.2.0", 5));
        assert!(!is_newer("1.2.0", 5, "1.2.0", 5));
    }

    #[test]
    fn handles_missing_segments() {
        assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.10", "1.9"), Ordering::Greater);
    }
}
