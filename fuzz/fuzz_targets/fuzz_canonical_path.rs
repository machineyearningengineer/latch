#![no_main]

use latch_kernel::CanonicalPath;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data)
        && let Ok(parsed) = CanonicalPath::parse(raw)
    {
        let s = parsed.as_str();
        assert!(s.starts_with('/'));
        assert!(s.split('/').all(|seg| seg != "." && seg != ".."));
        assert!(!s.contains("//"));
        assert!(!s.contains('\0'));
        assert_eq!(CanonicalPath::parse(s), Ok(parsed));
    }
});
