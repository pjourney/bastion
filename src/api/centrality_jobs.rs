//! Bounded, cancellable centrality jobs for the HTTP API.
//!
//! The TUI [`crate::jobs::JobManager`] stores collector/agent/report outcomes. Centrality
//! returns a graph report, so the API keeps a small in-memory registry with progress and a
//! cancellation flag.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

use crate::model::{CentralityPhase, CentralityProgress};
use crate::query::{CentralityReportView, centrality_view_with_control};

use super::ApiError;

const MAX_STORED_JOBS: usize = 16;
const MAX_CONCURRENT_JOBS: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CentralityJobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Serialize)]
pub struct CentralityJobView {
    pub job_id: Uuid,
    pub investigation_id: Uuid,
    pub status: CentralityJobStatus,
    pub progress: CentralityProgress,
    pub report: Option<CentralityReportView>,
    pub error: Option<String>,
}

struct CentralityJob {
    investigation_id: Uuid,
    cancel: Arc<AtomicBool>,
    state: Mutex<CentralityJobState>,
}

struct CentralityJobState {
    status: CentralityJobStatus,
    progress: CentralityProgress,
    report: Option<CentralityReportView>,
    error: Option<String>,
}

/// In-memory centrality job table. Cheap to clone through [`Arc`].
pub struct CentralityJobRegistry {
    jobs: Mutex<HashMap<Uuid, Arc<CentralityJob>>>,
    permits: Arc<Semaphore>,
}

impl Default for CentralityJobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CentralityJobRegistry {
    pub fn new() -> Self {
        Self {
            jobs: Mutex::new(HashMap::new()),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
        }
    }

    pub async fn start(
        self: &Arc<Self>,
        investigation_id: Uuid,
        workspace: crate::model::Workspace,
        directed: bool,
        top: Option<usize>,
    ) -> CentralityJobView {
        let job_id = Uuid::new_v4();
        let job = Arc::new(CentralityJob {
            investigation_id,
            cancel: Arc::new(AtomicBool::new(false)),
            state: Mutex::new(CentralityJobState {
                status: CentralityJobStatus::Queued,
                progress: CentralityProgress {
                    phase: CentralityPhase::PageRank,
                    completed: 0,
                    total: 1,
                },
                report: None,
                error: None,
            }),
        });
        {
            let mut jobs = self.jobs.lock().await;
            evict_finished(&mut jobs);
            jobs.insert(job_id, Arc::clone(&job));
        }
        let registry = Arc::clone(self);
        tokio::spawn(async move {
            registry
                .run_job(job_id, job, workspace, directed, top)
                .await;
        });
        self.view(job_id)
            .await
            .expect("job inserted before spawn returns")
    }

    pub async fn view(&self, job_id: Uuid) -> Option<CentralityJobView> {
        let job = {
            let jobs = self.jobs.lock().await;
            jobs.get(&job_id).cloned()
        }?;
        Some(snapshot(job_id, &job).await)
    }

    pub async fn cancel(&self, job_id: Uuid) -> Option<CentralityJobView> {
        let job = {
            let jobs = self.jobs.lock().await;
            jobs.get(&job_id).cloned()
        }?;
        job.cancel.store(true, Ordering::Relaxed);
        let mut state = job.state.lock().await;
        if matches!(
            state.status,
            CentralityJobStatus::Queued | CentralityJobStatus::Running
        ) {
            state.status = CentralityJobStatus::Cancelled;
            state.error = Some("centrality computation cancelled".into());
        }
        drop(state);
        Some(snapshot(job_id, &job).await)
    }

    async fn run_job(
        &self,
        job_id: Uuid,
        job: Arc<CentralityJob>,
        workspace: crate::model::Workspace,
        directed: bool,
        top: Option<usize>,
    ) {
        let permit = tokio::select! {
            permit = self.permits.acquire() => permit.ok(),
            _ = wait_until_cancelled(&job.cancel) => None,
        };
        if job.cancel.load(Ordering::Relaxed) {
            mark_cancelled(&job).await;
            return;
        }
        let Some(_permit) = permit else {
            mark_cancelled(&job).await;
            return;
        };
        {
            let mut state = job.state.lock().await;
            if state.status == CentralityJobStatus::Cancelled {
                return;
            }
            state.status = CentralityJobStatus::Running;
        }
        let cancel = Arc::clone(&job.cancel);
        let progress_job = Arc::clone(&job);
        let compute = tokio::task::spawn_blocking(move || {
            let mut on_progress = |progress: CentralityProgress| {
                if let Ok(mut state) = progress_job.state.try_lock() {
                    state.progress = progress;
                }
            };
            centrality_view_with_control(
                &workspace,
                directed,
                top,
                Some(cancel.as_ref()),
                Some(&mut on_progress),
            )
        })
        .await;
        let mut state = job.state.lock().await;
        if job.cancel.load(Ordering::Relaxed) || state.status == CentralityJobStatus::Cancelled {
            state.status = CentralityJobStatus::Cancelled;
            state.report = None;
            state.error = Some("centrality computation cancelled".into());
            return;
        }
        match compute {
            Ok(Ok(report)) => {
                state.status = CentralityJobStatus::Succeeded;
                state.progress = CentralityProgress {
                    phase: CentralityPhase::KCore,
                    completed: 1,
                    total: 1,
                };
                state.report = Some(report);
                state.error = None;
            }
            Ok(Err(error)) => {
                let message = error.to_string();
                if message.contains("cancelled") {
                    state.status = CentralityJobStatus::Cancelled;
                } else {
                    state.status = CentralityJobStatus::Failed;
                }
                state.error = Some(message);
            }
            Err(error) => {
                state.status = CentralityJobStatus::Failed;
                state.error = Some(error.to_string());
            }
        }
        let _ = job_id;
    }
}

async fn snapshot(job_id: Uuid, job: &CentralityJob) -> CentralityJobView {
    let state = job.state.lock().await;
    CentralityJobView {
        job_id,
        investigation_id: job.investigation_id,
        status: state.status,
        progress: state.progress.clone(),
        report: state.report.clone(),
        error: state.error.clone(),
    }
}

async fn mark_cancelled(job: &CentralityJob) {
    let mut state = job.state.lock().await;
    state.status = CentralityJobStatus::Cancelled;
    state.report = None;
    state.error = Some("centrality computation cancelled".into());
}

async fn wait_until_cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::Relaxed) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn evict_finished(jobs: &mut HashMap<Uuid, Arc<CentralityJob>>) {
    if jobs.len() < MAX_STORED_JOBS {
        return;
    }
    let finished: Vec<Uuid> = jobs
        .iter()
        .filter_map(|(id, job)| {
            job.state.try_lock().ok().and_then(|state| {
                matches!(
                    state.status,
                    CentralityJobStatus::Succeeded
                        | CentralityJobStatus::Failed
                        | CentralityJobStatus::Cancelled
                )
                .then_some(*id)
            })
        })
        .collect();
    for id in finished {
        if jobs.len() < MAX_STORED_JOBS {
            break;
        }
        jobs.remove(&id);
    }
}

pub fn job_not_found() -> ApiError {
    ApiError::not_found(color_eyre::eyre::eyre!("unknown centrality job"))
}
