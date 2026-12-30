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

    /// Trace a function back to its handlers. Without a function, list unresolved
    /// call sites and their handlers. Add --handler to filter the list.
    #[arg(long, conflicts_with_all = ["depth", "code", "search"])]
    pub reverse: bool,

    /// Trace an unresolved call by decimal slot PC. Add --code for the call in context.
    #[arg(long, value_name = "PC", conflicts_with_all = ["dispatcher", "handler", "function", "depth", "search"])]
    pub unresolved: Option<usize>,

    /// Follow at most N direct calls from the root. 0 shows the root alone.
    #[arg(long)]
    pub depth: Option<usize>,

    /// Print the selected pseudocode (entrypoint by default).
    #[arg(long, conflicts_with_all = ["search", "dot"])]
    pub code: bool,

    /// Find a case-insensitive literal in names and code, with call paths when scoped.
    #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub search: Option<String>,

    /// Print Graphviz DOT. Search and reverse queries keep shortest paths to matches.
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
    let output = query(cmd, &graph, || read(OutputFile::Pseudocode))?;
    match io::stdout().lock().write_all(output.as_bytes()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn query(
    cmd: &ExploreCmd,
    graph: &Graph<'_>,
    code: impl FnOnce() -> Result<String>,
) -> Result<String> {
    if let Some(site) = cmd.unresolved {
        let code = cmd.code.then(code).transpose()?;
        return graph.unresolved_site(site, cmd.dot, code.as_deref());
    }
    if cmd.reverse && !cmd.dispatcher && cmd.function.is_none() {
        return graph.unresolved_list(cmd.handler.as_deref(), cmd.dot);
    }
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
    if cmd.reverse {
        return Ok(graph.reverse_function(root.pc, cmd.dot));
    }
    let default_depth = if cmd.code {
        0
    } else if cmd.search.is_some() || cmd.dot {
        usize::MAX
    } else {
        1
    };
    let walk = scoped.then(|| graph.walk(root, cmd.depth.unwrap_or(default_depth)));
    if let Some(term) = &cmd.search {
        graph.search(&code()?, walk.as_ref(), term, cmd.dot)
    } else if cmd.dot {
        Ok(graph.dot(walk.as_ref()))
    } else if let Some(walk) = &walk {
        if cmd.code {
            graph.code(&code()?, walk)
        } else {
            Ok(graph.tree(walk))
        }
    } else {
        Ok(graph.overview())
    }
}
