//! Minimal read-only client for the Solana interpreter's loopback GDB stub.
//! The stub uses ELF file offsets for PCs, unlike the VM's instruction slots.
use anyhow::{bail, ensure, Context, Result};
use litesvm::debugger::gdb_parse_packet;
use solana_address::Address;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    time::Duration,
};

pub struct Remote(BufReader<TcpStream>);

impl Remote {
    pub fn new(stream: TcpStream) -> Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok(Self(BufReader::new(stream)))
    }

    fn send(&mut self, command: &str) -> Result<()> {
        let sum = command.bytes().fold(0u8, u8::wrapping_add);
        write!(self.0.get_mut(), "${command}#{sum:02x}")?;
        Ok(())
    }

    fn reply(&mut self) -> Result<String> {
        let mut bytes = Vec::new();
        self.0.by_ref().take(8192).read_until(b'#', &mut bytes)?;
        ensure!(bytes.pop() == Some(b'#'), "incomplete debugger packet");
        let mut sum = [0; 2];
        self.0.read_exact(&mut sum)?;
        let data = std::str::from_utf8(&bytes)?;
        let payload = data
            .trim_start_matches('+')
            .strip_prefix('$')
            .context("invalid debugger packet")?;
        let expected = u8::from_str_radix(std::str::from_utf8(&sum)?, 16)?;
        ensure!(
            payload.bytes().fold(0u8, u8::wrapping_add) == expected,
            "bad debugger checksum"
        );
        Ok(payload.to_owned())
    }

    fn read(&mut self, command: &str) -> Result<Vec<u8>> {
        self.send(command)?;
        let data = self.reply()?;
        gdb_parse_packet(&format!("${data}")).context("invalid debugger data")
    }

    pub fn metadata(&mut self) -> Result<(Address, usize)> {
        let data = String::from_utf8(self.read("qRcmd,6d65746164617461")?)?;
        ensure!(self.reply()? == "OK", "unsupported VM debug metadata");
        let get = |prefix: &str| data.trim().split(';').find_map(|s| s.strip_prefix(prefix));
        Ok((
            get("program_id=").context("missing program ID")?.parse()?,
            get("cpi_level=").context("missing CPI depth")?.parse()?,
        ))
    }

    pub fn registers(&mut self, offset: u64) -> Result<([u64; 12], u64)> {
        let mut regs = [0; 12];
        let data = self.read("g")?;
        ensure!(data.len() == 96, "expected 12 sBPF registers");
        for (register, bytes) in regs.iter_mut().zip(data.as_chunks::<8>().0) {
            *register = u64::from_le_bytes(*bytes);
        }
        let pc = regs[11].checked_sub(offset).context("PC precedes text")?;
        ensure!(pc % 8 == 0, "misaligned debugger PC");
        regs[11] = pc / 8;
        let remaining = u64::from_le_bytes(self.read("pc")?.as_slice().try_into()?);
        Ok((regs, remaining))
    }

    pub fn memory(&mut self, address: u64, length: usize) -> Result<Vec<u8>> {
        ensure!(
            (1..=256).contains(&length) && address.checked_add(length as u64).is_some(),
            "read 1..256 bytes within the VM address space"
        );
        let data = self.read(&format!("m{address:x},{length:x}"))?;
        ensure!(data.len() == length, "short debugger memory read");
        Ok(data)
    }

    pub fn dump(&mut self, start: u64, size: usize) -> Result<()> {
        let bytes = self.memory(start, size)?;
        for (row, data) in bytes.chunks(16).enumerate() {
            let ascii: String = data
                .iter()
                .map(|b| {
                    if b.is_ascii_graphic() {
                        *b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            eprintln!(
                "  {:#014x}  {:<32}  {ascii}",
                start + row as u64 * 16,
                hex::encode(data)
            );
        }
        Ok(())
    }

    pub fn breakpoint(&mut self, offset: u64, pc: usize, set: bool) -> Result<()> {
        let op = if set { "Z" } else { "z" };
        let address = offset + pc as u64 * 8;
        self.send(&format!("{op}0,{address:x},0"))?;
        ensure!(
            self.reply()? == "OK",
            "could not change breakpoint at PC {pc}"
        );
        Ok(())
    }

    pub fn resume(
        &mut self,
        single: bool,
        mut check_child: impl FnMut() -> Result<()>,
    ) -> Result<bool> {
        self.send(if single {
            "vCont;s:p1.-1"
        } else {
            "vCont;c:p1.-1"
        })?;
        // A CPI suspends the caller inside a syscall and starts another stub
        // at the same port. Service that connection before awaiting the parent.
        self.0
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(20)))?;
        loop {
            match self.0.fill_buf() {
                Ok([]) => bail!("interpreter disconnected"),
                Ok(bytes) if bytes[0] == b'+' => self.0.consume(1),
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    check_child()?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        self.0
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(5)))?;
        let reply = self.reply()?;
        match reply.as_bytes().first() {
            Some(b'W' | b'X') => Ok(false),
            Some(b'T' | b'S') => Ok(true),
            _ => bail!("unexpected debugger response {reply:?}"),
        }
    }
}
