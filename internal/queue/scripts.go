package queue

// The scripts. Each is one atomic step (job lifecycle, invariant 6). They take
// the time from the server's clock and use only commands the queue's account
// is allowed (see ACL), so a field is cleared by setting it to the empty
// string, never with HDEL.
//
// Every script is named; a script that changes is given a new name
// (admit.v2) and the old one stays for one release.

// prelude is shared by every script.
const prelude = `
local P = 'chiton:'
local GROUP = 'workers'
local DAY = 86400000
local function now() local t = redis.call('TIME'); return tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000) end
local function jobkey(jk) return P .. 'job:' .. jk end
local function leasekey(jk) return P .. 'lease:' .. jk end
-- A stream mark: ~ is the bundle stream (chiton:b), q the queue (chiton:q).
local function stream(m)
  if m == '~' then return P .. 'b' end
  return P .. 'q'
end
local function subkey(jk) return P .. 'sub:' .. jk end
local FAN = P .. 'fan'
-- smark is the mark of the stream the job's entry is in: ~ for a bundle and for an archive to be finished, q otherwise.
local function smark(jk)
  local r = redis.call('HMGET', jobkey(jk), 'kind', 'stage')
  if r[1] == 'bundle' or r[2] == 'finish' then return '~' end
  return 'q'
end
local RANK = {infected = 5, rejected = 4, failed = 3, limit = 2, clean = 1}
-- merge adds a result to the aggregate: the better rank wins, the lower entry number on a tie. A detection or a rejection stops
-- the archive: no more bundles are queued, and those not yet scanned are counted without being scanned.
local function merge(jk, outcome, entry, seq, name, reasons)
  local sk = subkey(jk)
  local rank = RANK[outcome] or 1
  local first = redis.call('HGET', sk, 'first')
  local replace = false
  if rank > 1 or first == '' then
    if first == '' then replace = true
    else
      local fr, fe = string.match(first, '^(%d+) (%-?%d+)')
      fr, fe = tonumber(fr), tonumber(fe)
      if rank > fr or (rank == fr and tonumber(entry) < fe) then replace = true end
    end
  end
  if replace then redis.call('HSET', sk, 'first', rank .. ' ' .. entry .. ' ' .. seq .. ' ' .. name) end
  if reasons ~= nil and reasons ~= '' then
    local have = redis.call('HGET', sk, 'notopened') or ''
    local seen = {}
    for w in string.gmatch(have, '[^,]+') do seen[w] = true end
    for w in string.gmatch(reasons, '[^,]+') do
      if not seen[w] then seen[w] = true; have = (have == '' and w) or (have .. ',' .. w) end
    end
    redis.call('HSET', sk, 'notopened', have)
  end
  if outcome == 'infected' or outcome == 'rejected' then redis.call('HSET', sk, 'stop', 1) end
end
-- rm acknowledges an entry and deletes it from its stream.
local function rm(mark, id)
  if mark ~= nil and mark ~= '' and id ~= nil and id ~= '' then
    redis.call('XACK', stream(mark), GROUP, id)
    redis.call('XDEL', stream(mark), id)
  end
end
-- push adds a new entry for the job to the stream with this mark and records it as the job's sid.
local function push(jk, mark)
  local id = redis.call('XADD', stream(mark), '*', 'j', jk)
  redis.call('HSET', jobkey(jk), 'sid', id)
  return id
end
-- holds: the caller holds the job when the record's epoch is the caller's and either the
-- lease names the caller and epoch, or there is no lease, the state is running or reported
-- and the record names the caller (a job that outlived an outage longer than the lease).
local function holds(jk, worker, epoch)
  local r = redis.call('HMGET', jobkey(jk), 'epoch', 'state', 'worker')
  if not r[1] or r[1] ~= tostring(epoch) then return false end
  local lease = redis.call('GET', leasekey(jk))
  if lease then return lease == worker .. ':' .. tostring(epoch) end
  return (r[2] == 'running' or r[2] == 'reported') and r[3] == worker
end
local function pending(mark)
  local s = stream(mark)
  if redis.call('EXISTS', s) == 0 then return 0 end
  for _, g in ipairs(redis.call('XINFO', 'GROUPS', s)) do
    local name, pend
    for i = 1, #g, 2 do
      if g[i] == 'name' then name = g[i + 1] elseif g[i] == 'pending' then pend = g[i + 1] end
    end
    if name == GROUP then return pend end
  end
  return 0
end
-- waiting counts queued and delayed jobs: the delayed set plus the queue's length less the group's pending entries.
local function waiting()
  local n = redis.call('ZCARD', P .. 'delayed')
  n = n + math.max(0, redis.call('XLEN', stream('q')) - pending('q'))
  return n
end
-- finish queues an archive whose walk is over and whose bundles are all done in the bundle stream, to be finished.
local function finish(pk)
  redis.call('HSET', jobkey(pk), 'stage', 'finish', 'state', 'queued', 'worker', '')
  push(pk, '~')
end
-- complete is whether the archive's walk is over and every bundle it queued is done.
local function complete(pk)
  local a = redis.call('HMGET', subkey(pk), 'walked', 'done', 'queued')
  return a[1] == '1' and tonumber(a[2]) == tonumber(a[3])
end
-- bdone counts a bundle's result into its archive's aggregate, unless the archive has ended or its walk was started afresh, and
-- queues the archive to be finished when this was the last piece of work.
local function bdone(pk, gen, outcome, entry, seq, name, reasons)
  if redis.call('EXISTS', jobkey(pk)) == 0 then return 1 end
  local g = redis.call('HGET', subkey(pk), 'gen')
  if not g or g ~= tostring(gen) then return 1 end
  redis.call('HINCRBY', subkey(pk), 'done', 1)
  if outcome ~= 'skipped' then merge(pk, outcome, entry, seq, name, reasons) end
  if complete(pk) and redis.call('HGET', jobkey(pk), 'state') == 'fanned' then
    finish(pk)
    return 'finish'
  end
  return 1
end
`

// scriptSources maps a script's name to its body (after the prelude).
var scriptSources = map[string]string{
	// ARGV: jk consumer jobId (unused) repo format name version opts sealed expires queueLimit consumerLimit memoryOver scratchOver
	"admit": `
local jk, consumer = ARGV[1], ARGV[2]
if redis.call('EXISTS', jobkey(jk)) == 1 then return 'duplicate' end
local undel = redis.call('EXISTS', P .. 'undel:' .. jk) == 1
if redis.call('EXISTS', P .. 'done:' .. jk) == 1 and not undel then return 'duplicate' end
if ARGV[14] == '1' then return 'memory' end
if ARGV[15] == '1' then return 'scratch' end
if waiting() >= tonumber(ARGV[12]) then return 'full' end
local t = now()
local cj = P .. 'cj:' .. consumer
redis.call('ZREMRANGEBYSCORE', cj, '-inf', t)
if redis.call('ZCARD', cj) >= tonumber(ARGV[13]) then return 'consumer_full' end
redis.call('HSET', jobkey(jk),
  'v', 1, 'state', 'queued', 'consumer', consumer, 'jobId', ARGV[3],
  'repo', ARGV[5], 'format', ARGV[6], 'name', ARGV[7], 'version', ARGV[8], 'opts', ARGV[9],
  'sealed', ARGV[10], 'admitted', t, 'expires', ARGV[11],
  'attempts', 0, 'epoch', 0, 'yields', 0, 'lost', 0, 'sid', '', 'worker', '', 'started', 0)
redis.call('PEXPIRE', jobkey(jk), DAY)
push(jk, 'q')
redis.call('ZADD', cj, t + DAY, jk)
if undel then
  local u = redis.call('HMGET', P .. 'undel:' .. jk, 'outcome', 'result')
  redis.call('HSET', jobkey(jk), 'outcome', u[1], 'result', u[2])
  redis.call('DEL', P .. 'undel:' .. jk, P .. 'done:' .. jk)
  return 'redelivered'
end
return 'ok'
`,
	// ARGV: jk mark entryId worker leaseMs
	"take": `
local jk, mark, id, worker = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
local r = redis.call('HMGET', jobkey(jk), 'sid', 'expires', 'consumer', 'kind', 'parent', 'gen')
if not r[1] then rm(mark, id) return {'gone'} end
if r[1] ~= id then rm(mark, id) return {'stale'} end
local t = now()
local exp = tonumber(r[2]) or 0
local bundle = r[4] == 'bundle'
if exp > 0 and exp <= t then
  rm(mark, id)
  redis.call('DEL', jobkey(jk))
  if not bundle then redis.call('ZREM', P .. 'cj:' .. r[3], jk) end
  return {'expired'}
end
if bundle then
  -- Its archive has ended, or its walk was started afresh: nobody wants it.
  local g = redis.call('HGET', subkey(r[5]), 'gen')
  if redis.call('EXISTS', jobkey(r[5])) == 0 or not g or g ~= r[6] then
    rm(mark, id)
    redis.call('DEL', jobkey(jk))
    return {'gone'}
  end
end
local lease = redis.call('GET', leasekey(jk))
if lease then
  local holder = string.match(lease, '^(.*):%d+$')
  if holder ~= worker then return {'held'} end -- the entry stays pending for the reaper
end
redis.call('HINCRBY', jobkey(jk), 'attempts', 1)
local epoch = redis.call('HINCRBY', jobkey(jk), 'epoch', 1)
redis.call('HSET', jobkey(jk), 'state', 'running', 'worker', worker, 'started', t)
redis.call('SET', leasekey(jk), worker .. ':' .. epoch, 'PX', tonumber(ARGV[5]))
return {'ok', redis.call('HGETALL', jobkey(jk))}
`,
	// ARGV: jk worker epoch leaseMs
	"renew": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
redis.call('SET', leasekey(jk), ARGV[2] .. ':' .. ARGV[3], 'PX', tonumber(ARGV[4]))
return 1
`,
	// ARGV: jk worker epoch delayMs
	"defer": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local r = redis.call('HMGET', jobkey(jk), 'sid', 'attempts')
local a = tonumber(r[2]) - 1
if a < 0 then a = 0 end
local sm = smark(jk)
redis.call('HSET', jobkey(jk), 'state', 'delayed', 'attempts', a, 'sid', '', 'worker', '')
redis.call('DEL', leasekey(jk))
redis.call('ZADD', P .. 'delayed', now() + tonumber(ARGV[4]), jk)
rm(sm, r[1])
return 1
`,
	// ARGV: jk worker epoch maxYields maxAttempts
	"yield": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 'not_held' end
local r = redis.call('HMGET', jobkey(jk), 'sid', 'attempts', 'yields', 'result')
local yields = tonumber(r[3]) + 1
local attempts = tonumber(r[2])
if yields <= tonumber(ARGV[4]) then
  attempts = attempts - 1
  if attempts < 0 then attempts = 0 end
  redis.call('HSET', jobkey(jk), 'yields', yields, 'attempts', attempts)
elseif attempts >= tonumber(ARGV[5]) and (not r[4] or r[4] == '') then
  return 'exhausted'
else
  redis.call('HSET', jobkey(jk), 'yields', yields)
end
redis.call('DEL', leasekey(jk))
local sm = smark(jk)
rm(sm, r[1])
push(jk, sm)
redis.call('HSET', jobkey(jk), 'state', 'queued', 'worker', '')
return 'requeued'
`,
	"release": `
local t = now()
local due = redis.call('ZRANGEBYSCORE', P .. 'delayed', '-inf', t, 'LIMIT', 0, 100)
local n = 0
for _, jk in ipairs(due) do
  if redis.call('EXISTS', jobkey(jk)) == 1 then
    push(jk, smark(jk))
    redis.call('HSET', jobkey(jk), 'state', 'queued')
    n = n + 1
  end
  redis.call('ZREM', P .. 'delayed', jk)
end
return n
`,
	// ARGV: jk worker epoch outcome result
	"report": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
redis.call('HSET', jobkey(jk), 'outcome', ARGV[4], 'result', ARGV[5], 'state', 'reported')
return 1
`,
	// ARGV: jk worker epoch outcome
	"complete": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local r = redis.call('HMGET', jobkey(jk), 'sid', 'consumer', 'outcome', 'result')
redis.call('SET', P .. 'done:' .. jk, ARGV[4], 'PX', DAY)
if ARGV[4] == 'undelivered' then
  redis.call('HSET', P .. 'undel:' .. jk, 'outcome', r[3] or '', 'result', r[4] or '')
  redis.call('PEXPIRE', P .. 'undel:' .. jk, DAY)
end
rm(smark(jk), r[1])
redis.call('DEL', jobkey(jk), leasekey(jk), subkey(jk))
redis.call('ZREM', P .. 'cj:' .. r[2], jk)
redis.call('ZREM', FAN, jk)
return 1
`,
	// ARGV: jk mark entryId maxAttempts maxLost lost(1 when the holder's pod is gone)
	"requeue": `
local jk, mark, id = ARGV[1], ARGV[2], ARGV[3]
local r = redis.call('HMGET', jobkey(jk), 'sid', 'attempts', 'state', 'lost')
if not r[1] then rm(mark, id) return 'gone' end
-- An entry that is not the record's current one is stale: queueing the job again would duplicate it.
if r[1] ~= id then rm(mark, id) return 'gone' end
if redis.call('EXISTS', leasekey(jk)) == 1 then return 'live' end
if ARGV[6] == '1' then
  -- The holder's pod vanished: that is not the job's fault, so the take is given back, up to MAX_LOST times.
  local attempts = math.max(tonumber(r[2]) - 1, 0)
  local lost = (tonumber(r[4]) or 0) + 1
  redis.call('HSET', jobkey(jk), 'attempts', attempts, 'lost', lost)
  if lost >= tonumber(ARGV[5]) then return 'exhausted' end
elseif tonumber(r[2]) >= tonumber(ARGV[4]) then return 'exhausted' end
rm(mark, id)
push(jk, mark)
redis.call('HSET', jobkey(jk), 'state', 'queued', 'worker', '')
return 'requeued'
`,
	// ARGV: jk mode(worker|reaper|deadline) worker epoch maxAttempts reason maxLost
	"bury": `
local jk = ARGV[1]
local r = redis.call('HMGET', jobkey(jk), 'sid', 'consumer', 'state', 'attempts', 'kind', 'parent', 'gen', 'lost', 'seq')
if not r[1] then return 0 end
if ARGV[2] == 'worker' then
  if not holds(jk, ARGV[3], ARGV[4]) then return 0 end
elseif ARGV[2] == 'deadline' then
  -- The reaper's call for an archive whose bundles have not all ended by the job deadline.
  if r[3] ~= 'fanned' then return 0 end
else
  if not (r[3] == 'running' or r[3] == 'reported' or r[3] == 'queued') then return 0 end
  if redis.call('EXISTS', leasekey(jk)) == 1 then return 0 end
  if tonumber(r[4]) < tonumber(ARGV[5]) and (tonumber(r[8]) or 0) < tonumber(ARGV[7]) then return 0 end
end
if r[5] == 'bundle' then
  -- A bundle that gave up ends as a failed result of its archive, so that it counts: no callback, no dead-set entry.
  rm('~', r[1])
  redis.call('DEL', leasekey(jk), jobkey(jk))
  bdone(r[6], r[7], 'failed', r[9] or '0', r[9] or '0', ARGV[6], '')
  return 1
end
rm(smark(jk), r[1])
redis.call('DEL', leasekey(jk))
redis.call('HSET', jobkey(jk), 'state', 'dead', 'error', ARGV[6], 'sid', '', 'worker', '')
redis.call('ZADD', P .. 'dead', now(), jk)
redis.call('ZREM', P .. 'cj:' .. r[2], jk)
redis.call('PEXPIRE', jobkey(jk), 7 * DAY)
redis.call('DEL', subkey(jk))
redis.call('ZREM', FAN, jk)
return 1
`,
	// ARGV: jk worker epoch max afresh(1 or empty). The generation comes from a counter of the service's, so that no bundle of an
	// earlier record of the same job key can ever belong to a new walk.
	"fanout": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return {'busy'} end
if not redis.call('ZSCORE', FAN, jk) then
  if redis.call('ZCARD', FAN) >= tonumber(ARGV[4]) then return {'busy'} end
  redis.call('ZADD', FAN, now(), jk)
end
local g = redis.call('HGET', subkey(jk), 'gen')
if not g or ARGV[5] == '1' then
  local gen = redis.call('HINCRBY', P .. 'meta', 'gen', 1)
  redis.call('DEL', subkey(jk))
  redis.call('HSET', subkey(jk), 'gen', gen, 'queued', 0, 'done', 0, 'resumeat', 0, 'resumesha', '', 'walked', 0, 'stop', 0,
    'first', '', 'notopened', '', 'sha', '', 'size', 0)
  redis.call('PEXPIRE', subkey(jk), DAY)
  return {'fresh', redis.call('HGETALL', subkey(jk))}
end
return {'resume', redis.call('HGETALL', subkey(jk))}
`,
	// ARGV: parent worker epoch gen n form sha256 resumeAt resumeSHA
	"admitbundle": `
local jk, gen, n = ARGV[1], ARGV[4], tonumber(ARGV[5])
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local a = redis.call('HMGET', subkey(jk), 'gen', 'stop', 'queued')
if not a[1] or a[1] ~= gen or a[2] == '1' then return 0 end
local queued = tonumber(a[3])
if n < queued then return 1 end -- queued by an earlier attempt
if n > queued then return redis.error_reply('admitbundle: bundle ' .. n .. ' after ' .. queued .. ' queued') end
local p = redis.call('HMGET', jobkey(jk), 'expires', 'name', 'repo', 'format', 'version')
local bk = jk .. '.' .. n
redis.call('DEL', leasekey(bk))
redis.call('HSET', jobkey(bk),
  'v', 1, 'kind', 'bundle', 'parent', jk, 'gen', gen, 'seq', n, 'state', 'queued', 'consumer', '', 'jobId', '',
  'repo', p[3], 'format', p[4], 'name', p[2], 'version', p[5], 'opts', '', 'sealed', '', 'admitted', now(), 'expires', p[1],
  'attempts', 0, 'epoch', 0, 'yields', 0, 'lost', 0, 'sha', ARGV[7], 'form', ARGV[6], 'sid', '', 'worker', '', 'started', 0)
redis.call('PEXPIRE', jobkey(bk), DAY)
push(bk, '~')
redis.call('HINCRBY', subkey(jk), 'queued', 1)
redis.call('HSET', subkey(jk), 'resumeat', ARGV[8], 'resumesha', ARGV[9])
return 1
`,
	// ARGV: parent worker epoch gen sha256 size outcome entry name reasons
	"walked": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return '' end
if redis.call('HGET', subkey(jk), 'gen') ~= ARGV[4] then return '' end
if ARGV[7] ~= '' then merge(jk, ARGV[7], ARGV[8], -1, ARGV[9], ARGV[10]) end
redis.call('HSET', subkey(jk), 'walked', 1, 'sha', ARGV[5], 'size', ARGV[6])
local sid = redis.call('HGET', jobkey(jk), 'sid')
redis.call('DEL', leasekey(jk))
rm('q', sid)
redis.call('HSET', jobkey(jk), 'sid', '')
if complete(jk) then
  finish(jk)
  return 'finish'
end
redis.call('HSET', jobkey(jk), 'state', 'fanned', 'worker', '')
return 'fanned'
`,
	// ARGV: bundle worker epoch outcome entry name reasons
	"bundledone": `
local bk = ARGV[1]
if not holds(bk, ARGV[2], ARGV[3]) then return 0 end
local r = redis.call('HMGET', jobkey(bk), 'sid', 'parent', 'gen', 'seq')
rm('~', r[1])
redis.call('DEL', leasekey(bk), jobkey(bk))
return bdone(r[2], r[3], ARGV[4], ARGV[5], r[4], ARGV[6], ARGV[7])
`,
	// ARGV: jk
	"revive": `
local jk = ARGV[1]
local r = redis.call('HMGET', jobkey(jk), 'state', 'consumer')
if r[1] ~= 'dead' then return 'notdead' end
redis.call('HSET', jobkey(jk), 'attempts', 0, 'yields', 0, 'state', 'queued', 'error', '', 'stage', '')
push(jk, 'q')
redis.call('ZREM', P .. 'dead', jk)
redis.call('PEXPIRE', jobkey(jk), DAY)
redis.call('ZADD', P .. 'cj:' .. r[2], now() + DAY, jk)
return 'ok'
`,
}
