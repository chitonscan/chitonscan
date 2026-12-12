//! magika-pipe: Google's Magika content model over standard input and output, one process for many samples.
//! See docs/lld/inspect.md in chitonscan-design.
//!
//! A request is the artefact's size as eight bytes, then its head and its tail, each after its length as four, all big
//! endian. Each answer is one line of JSON. The process ends when standard input does, or at the first error.

use std::io::{self, Read, Write};

/// The most bytes of either end that a request may carry: the model reads one block of each.
const MAX_END: usize = 4096;

/// The two ends of an artefact, standing for the whole of it.
struct Sample {
    size: u64,
    head: Vec<u8>,
    tail: Vec<u8>,
}

impl magika::SyncInput for &Sample {
    fn length(&self) -> magika::Result<u64> {
        Ok(self.size)
    }

    fn read_at(&mut self, buffer: &mut [u8], offset: u64) -> magika::Result<()> {
        let end = offset + buffer.len() as u64;
        let tail_start = self.size - self.tail.len() as u64;
        let from = if end <= self.head.len() as u64 {
            &self.head[offset as usize..]
        } else if offset >= tail_start && end <= self.size {
            &self.tail[(offset - tail_start) as usize..]
        } else {
            return Err(io::Error::other("the model read outside the sample").into());
        };
        buffer.copy_from_slice(&from[..buffer.len()]);
        Ok(())
    }
}

fn read_end(input: &mut impl Read, size: u64) -> io::Result<Vec<u8>> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_END || length as u64 > size {
        return Err(io::Error::other("a sample longer than allowed"));
    }
    let mut end = vec![0; length];
    input.read_exact(&mut end)?;
    Ok(end)
}

/// The next request, or None at the end of the input.
fn read_sample(input: &mut impl Read) -> io::Result<Option<Sample>> {
    let mut size = [0; 8];
    if input.read(&mut size[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut size[1..])?;
    let size = u64::from_be_bytes(size);
    let head = read_end(input, size)?;
    let tail = read_end(input, size)?;
    Ok(Some(Sample { size, head, tail }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("magika 1.1.0 {}", magika::MODEL_NAME);
        return Ok(());
    }
    if !args.is_empty() {
        return Err("usage: magika-pipe [--version]".into());
    }
    let mut session = magika::Session::builder().with_intra_threads(1).with_inter_threads(1).build()?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(sample) = read_sample(&mut input)? {
        let answer = session.identify_content_sync(&sample)?;
        // The labels are the model's own, plain ASCII words: none needs escaping.
        writeln!(output, "{{\"type\":\"{}\",\"score\":{}}}", answer.info().label, answer.score())?;
        output.flush()?;
    }
    Ok(())
}
