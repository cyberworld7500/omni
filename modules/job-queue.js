const fs = require('fs');
const path = require('path');

/**
 * JobQueue — Persistent queue for crash recovery and scan state.
 * Stores job status to disk so operations survive bot/agent restarts.
 */
class JobQueue {
  constructor(queueDir) {
    this.queueDir = queueDir || path.join(process.cwd(), 'jobs');
    if (!fs.existsSync(this.queueDir)) fs.mkdirSync(this.queueDir, { recursive: true });
    this.currentJob = null;
  }

  _jobPath(id) { return path.join(this.queueDir, id + '.json'); }

  createJob(type, targets, meta) {
    const id = 'job_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
    const job = {
      id: id,
      type: type,
      targets: targets,
      total: targets.length,
      completed: 0,
      failed: 0,
      findings: [],
      status: 'running',
      created: Date.now(),
      updated: Date.now(),
      meta: meta || {}
    };
    this.currentJob = job;
    this._save(job);
    return job;
  }

  _save(job) {
    job.updated = Date.now();
    fs.writeFileSync(this._jobPath(job.id), JSON.stringify(job, null, 2));
  }

  update(jobId, patch) {
    const job = this.load(jobId);
    if (!job) return null;
    Object.assign(job, patch);
    this._save(job);
    if (this.currentJob && this.currentJob.id === jobId) this.currentJob = job;
    return job;
  }

  markTargetDone(jobId, target, success, findings) {
    const job = this.load(jobId);
    if (!job) return;
    job.completed++;
    if (!success) job.failed++;
    if (findings && findings.length > 0) {
      job.findings.push({ target: target, findings: findings, time: Date.now() });
    }
    if (job.completed >= job.total) job.status = 'completed';
    this._save(job);
  }

  load(jobId) {
    try {
      return JSON.parse(fs.readFileSync(this._jobPath(jobId), 'utf8'));
    } catch (e) { return null; }
  }

  list() {
    return fs.readdirSync(this.queueDir)
      .filter(f => f.endsWith('.json'))
      .map(f => this.load(f.replace('.json', '')))
      .filter(Boolean)
      .sort((a, b) => b.created - a.created);
  }

  getLastRunning() {
    const jobs = this.list().filter(j => j.status === 'running');
    return jobs.length > 0 ? jobs[0] : null;
  }

  delete(jobId) {
    try { fs.unlinkSync(this._jobPath(jobId)); } catch (e) {}
  }
}

module.exports = JobQueue;

