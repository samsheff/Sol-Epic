use crate::reverse::{
    decompiler::navigation::{Graph, Program},
    OutputFile,
};
use anyhow::{Context, Result};
use clap::Args;
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
};

#[derive(Args)]
pub struct ExploreCmd {
    /// Output directory or program.json produced by decompile.
    pub directory: PathBuf,

    /// Start at the dispatcher. For multiple dispatchers, use --function with a PC.
    #[arg(long, conflicts_with_all = ["handler", "function"])]
    pub dispatcher: bool,

    /// Start at a handler name, wire tag (0x00), or quoted index ('#0').
    #[arg(long, conflicts_with = "function")]
    pub handler: Option<String>,

    /// Start at a function's slot PC, symbol or pseudocode label.
    #[arg(long)]
    pub function: Option<String>,

    /// Follow at most N direct calls from the root. 0 shows the root alone.
    #[arg(long)]
    pub depth: Option<usize>,

    /// Print the selected pseudocode (entrypoint by default).
    #[arg(long, conflicts_with_all = ["search", "dot"])]
    pub code: bool,

    /// Find a case-insensitive literal in names and code, with call paths when scoped.
    #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub search: Option<String>,

    /// Print Graphviz DOT. With --search, keep shortest paths to hits from the selected root or entrypoint.
    #[arg(long)]
    pub dot: bool,
}

pub fn run(cmd: &ExploreCmd) -> Result<()> {
    let directory = if cmd
        .directory
        .ends_with(OutputFile::Program.default_filename())
        && cmd.directory.is_file()
    {
        cmd.directory.parent().unwrap()
    } else {
        &cmd.directory
    };
    let read = |file: OutputFile| {
        let path = directory.join(file.default_filename());
        fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}. Run decompile first", path.display()))
    };
    let program: Program =
        serde_json::from_str(&read(OutputFile::Program)?).context("invalid program.json")?;
    let graph = Graph::new(&program)?;
    let scoped = cmd.dispatcher
        || cmd.handler.is_some()
        || cmd.function.is_some()
        || cmd.depth.is_some()
        || cmd.code
        || (cmd.dot && cmd.search.is_some());
    let root = if cmd.dispatcher {
        graph.dispatcher()?
    } else {
        graph.root(cmd.handler.as_deref(), cmd.function.as_deref())?
    };
    let default_depth = if cmd.code {
        0
    } else if cmd.search.is_some() || cmd.dot {
        usize::MAX
    } else {
        1
    };
    let walk = scoped.then(|| graph.walk(root, cmd.depth.unwrap_or(default_depth)));
    let output = if let Some(term) = &cmd.search {
        graph.search(&read(OutputFile::Pseudocode)?, walk.as_ref(), term, cmd.dot)?
    } else if cmd.dot {
        graph.dot(walk.as_ref())
    } else if let Some(walk) = &walk {
        if cmd.code {
            graph.code(&read(OutputFile::Pseudocode)?, walk)?
        } else {
            graph.tree(walk)
        }
    } else {
        graph.overview()
    };
    match io::stdout().lock().write_all(output.as_bytes()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}
