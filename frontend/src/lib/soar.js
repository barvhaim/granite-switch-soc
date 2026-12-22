// The mock SOAR: the tools a response playbook acts on, simulated. What reaches them is real:
// each triage's verdict, its next action and what to block come from the Granite Switch
// adapters, and the response plan (backend/app/soar.py) marks each action auto or needs
// approval. The tools only answer the way a firewall, an EDR or an identity provider would.

export const ACTION_LABEL = {
  isolate_host: 'Isolate the host',
  block_indicators: 'Block the attacker’s indicators',
  purge_email: 'Purge the email from every mailbox',
  reset_credentials: 'Reset the user’s credentials',
  revoke_sessions: 'Revoke the account’s sessions',
  escalate: 'Escalate to incident response',
  investigate: 'Open an investigation task',
  close_case: 'Close the case',
  notify_reporter: 'Answer the reporter',
  notify_user: 'Warn the employee',
  notify_team: 'Alert the team',
  open_change: 'Open a patch change',
  accept_risk: 'Accept the risk',
  hunt: 'Hunt for the indicators',
  open_detection_task: 'Add detections to the backlog',
  file_report: 'File the report',
  quarantine_output: 'Quarantine the tool output',
  stop_agent_run: 'Stop the agent’s run',
}

export const TOOL = {
  isolate_host: 'EDR',
  block_indicators: 'Firewall',
  purge_email: 'Mail gateway',
  reset_credentials: 'Identity provider',
  revoke_sessions: 'Identity provider',
  escalate: 'Case management',
  investigate: 'Case management',
  close_case: 'Case management',
  notify_reporter: 'Email',
  notify_user: 'Chat',
  notify_team: 'Chat',
  open_change: 'Change management',
  accept_risk: 'Risk register',
  hunt: 'SIEM',
  open_detection_task: 'Detection backlog',
  file_report: 'Threat intel',
  quarantine_output: 'AI gateway',
  stop_agent_run: 'AI gateway',
}

// A ticket number that stays the same for the same case and action.
export function ref(prefix, ...parts) {
  let h = 2166136261
  for (const c of parts.join('/')) h = Math.imul(h ^ c.charCodeAt(0), 16777619)
  return `${prefix}-${1000 + (Math.abs(h) % 9000)}`
}

const list = (xs) => xs.join(', ')

// What the tool says it did. `chosen` is what the analyst picked to block, when no adapter
// chose; `verdict` is the triage's, for closing the case.
export function perform(caseId, action, { chosen, verdict } = {}) {
  const t = action.target || {}
  const who = t.user || 'the user'
  switch (action.type) {
    case 'isolate_host':
      return `Isolated ${t.host}. It can reach only the EDR console.`
    case 'block_indicators': {
      const values = chosen ?? (t.indicators || []).map((i) => i.value)
      return `Added ${list(values)} to the block list, rule ${ref('FW', caseId, values.join())}.`
    }
    case 'purge_email':
      return `Removed ${t.subject ? `“${t.subject}”` : 'the message'} from every mailbox it reached.`
    case 'reset_credentials':
      return `Reset the password of ${who}. A new one is set at the next sign-in.`
    case 'revoke_sessions':
      return `Revoked every session and token of ${who}.`
    case 'escalate':
      return `Opened incident ${ref('INC', caseId)} for incident response.`
    case 'investigate':
      return `Opened task ${ref('TSK', caseId)} for an analyst.`
    case 'close_case':
      return verdict ? `Closed the case as ${verdict.toLowerCase()}.` : 'Closed the case.'
    case 'notify_reporter':
      return `Thanked ${who} for the report and told them the outcome.`
    case 'notify_user':
      return `Sent ${who} a warning about the conversation.`
    case 'notify_team':
      return `Posted the alert to the ${t.team} channel.`
    case 'open_change':
      return `Opened change ${ref('CHG', caseId)} to patch ${t.cve || 'the CVE'}, due ${t.due}.`
    case 'accept_risk':
      return `Recorded the accepted risk, ${ref('RSK', caseId)}.`
    case 'hunt':
      return `Started a 30-day hunt for ${list(t.indicators || [])}.`
    case 'open_detection_task':
      return `Added ${ref('DET', caseId)} to the detection backlog.`
    case 'file_report':
      return 'Filed the report with the threat intel team.'
    case 'quarantine_output':
      return `Quarantined the tool output${t.ticket ? ` on ${t.ticket}` : ''}.`
    case 'stop_agent_run':
      return `Stopped the run of ${t.agent || 'the agent'}.`
    default:
      return 'Done.'
  }
}

// Blocking that waits for a person because no adapter chose what to block: the analyst picks
// from the pattern matches.
export const needsPick = (action) =>
  action.type === 'block_indicators' && !action.target?.indicators?.length && action.target?.candidates?.length > 0

export const labelOf = (a) => ACTION_LABEL[a.type] ?? a.type

// A new case from a finished triage: auto actions queued, the rest waiting for a person.
export function openCase(result, now = new Date().toISOString()) {
  const actions = (result.response?.actions || []).map((a) => ({
    ...a,
    state: a.automation === 'auto' ? 'queued' : 'waiting',
  }))
  const log = [{ at: now, text: 'The playbook took the triage’s response plan.' }]
  for (const a of actions) if (a.state === 'waiting') log.push({ at: now, text: `Waiting for approval: ${labelOf(a)}` })
  if (!actions.length) log.push({ at: now, text: 'The plan has no actions.' })
  return { opened: now, actions, log }
}

// Where a case is, from its triage run and its actions, for the case list.
export function caseState(run, kase) {
  if (run?.status === 'running') return { key: 'running', label: 'Triage running' }
  if (!kase) {
    if (run?.status === 'error' || run?.status === 'stopped') return { key: 'stopped', label: 'Triage stopped' }
    if (run?.result) return { key: 'triaged', label: 'Triaged' }
    return { key: 'new', label: 'New' }
  }
  const n = (s) => kase.actions.filter((a) => a.state === s).length
  if (n('queued') || n('running')) return { key: 'acting', label: 'Acting' }
  if (n('waiting')) return { key: 'waiting', label: `${n('waiting')} waiting for approval` }
  return { key: 'done', label: n('rejected') ? `Done, ${n('rejected')} rejected` : 'Done' }
}
