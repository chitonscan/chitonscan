//! binwalk-pipe: binwalk's signature scan of standard input, the result on standard output.
//! See docs/lld/inspect.md in chitonscan-design.
//!
//! The answer is one JSON object: `size`, the number of bytes read and scanned, and `file_map`, what was found in
//! them. There is no answer, and the status is not zero, unless all of the input was read.
//!
//! It calls the library's `scan` on the bytes it read, not `analyze`, which reports a file it cannot read as one with
//! nothing in it, and it has no thread pool to end before the scan has run, as binwalk's own program does.

use std::io::{self, Read, Write};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("binwalk 3.1.0");
        return Ok(());
    }
    if !args.is_empty() {
        return Err("usage: binwalk-pipe [--version]".into());
    }
    let mut data = Vec::new();
    io::stdin().lock().read_to_end(&mut data)?;
    let found = binwalk::Binwalk::new().scan(&data);
    let answer = serde_json::json!({"size": data.len(), "file_map": found});
    let mut output = io::stdout().lock();
    writeln!(output, "{answer}")?;
    output.flush()?;
    Ok(())
}
