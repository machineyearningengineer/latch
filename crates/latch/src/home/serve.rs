//! `latch home serve`: home's side. Another machine runs it over SSH, and it passes each
//! connection on to this machine's daemon. It is all an SSH key needs to be allowed to run.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::io::AsyncWriteExt as _;
use tokio::sync::mpsc;

use super::link::{Frame, Open, QUEUE, carry, deliver, lock, read_frame, write_frame};
use super::ssh::{GENERATION, Hello, Role};
use crate::config::StatePaths;
use crate::daemon::remote;
use crate::store::Store;
use crate::store::home::elsewhere;

/// The first line of `role`, which says why if nothing can follow.
pub(super) fn hello(
    paths: &StatePaths,
    role: Role,
    refused: Option<String>,
) -> Result<Hello, String> {
    let store = Store::open(&paths.db_file).map_err(|e| e.to_string())?;
    Ok(Hello {
        latch_home: GENERATION,
        role,
        machine_id: store.machine_id().map_err(|e| e.to_string())?,
        version: crate::compat::current_version().to_owned(),
        enrolled: matches!(crate::store::presence::load(&paths.db_file), Ok(Some(_))),
        refused,
    })
}

pub(super) async fn write_line(
    out: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &impl serde::Serialize,
) -> Result<(), String> {
    let mut line = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    line.push(b'\n');
    out.write_all(&line).await.map_err(|e| e.to_string())?;
    out.flush().await.map_err(|e| e.to_string())
}

pub(crate) async fn run(paths: &StatePaths) -> Result<(), String> {
    paths.ensure_dirs().map_err(|e| e.to_string())?;
    let mut stdout = tokio::io::stdout();
    let ready = match elsewhere(&paths.root) {
        Some(why) => Err(why),
        None => remote::ready(paths).await,
    };
    let refused = ready.err();
    let stop = refused.is_some();
    write_line(&mut stdout, &hello(paths, Role::Serve, refused)?).await?;
    if stop {
        return Ok(());
    }

    let (out, mut frames) = mpsc::channel::<(u32, Frame)>(QUEUE);
    let writing = async {
        while let Some((id, frame)) = frames.recv().await {
            if write_frame(&mut stdout, id, &frame).await.is_err() {
                break;
            }
        }
    };
    let reading = async {
        let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
        let open: Open = Arc::new(std::sync::Mutex::new(HashMap::new()));
        while let Some((id, frame)) = read_frame(&mut stdin).await {
            if frame != Frame::Open {
                deliver(&open, id, frame).await;
                continue;
            }
            let (tx, rx) = mpsc::channel(QUEUE);
            lock(&open).insert(id, tx);
            let sock = paths.data_sock.clone();
            let (out, open) = (out.clone(), Arc::clone(&open));
            tokio::spawn(async move {
                match remote::dial(&sock).await {
                    Ok(stream) => {
                        let _ = out.send((id, Frame::Opened)).await;
                        carry(stream, id, &out, rx).await;
                    }
                    Err(why) => {
                        let _ = out.send((id, Frame::Refused(why))).await;
                    }
                }
                lock(&open).remove(&id);
            });
        }
    };
    tokio::select! {
        () = writing => {}
        () = reading => {}
    }
    Ok(())
}
