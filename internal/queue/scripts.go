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
-- A lane that starts with ~ is the lane's bundle stream (chiton:b:{lane}), one that starts with ^ its unpack stream
-- (chiton:u:{lane}, read by the unpackers' group); any other is its job stream.
local UGROUP = 'unpackers'
local function stream(lane)
  local c = string.sub(lane, 1, 1)
  if c == '~' then return P .. 'b:' .. string.sub(lane, 2) end
  if c == '^' then return P .. 'u:' .. string.sub(lane, 2) end
  return P .. 'q:' .. lane
end
local function grp(lane)
  if string.sub(lane, 1, 1) == '^' then return UGROUP end
  return GROUP
end
local function subkey(jk) return P .. 'sub:' .. jk end
local function bdkey(jk) return P .. 'bd:' .. jk end
local SEP = string.char(31)
-- slane is the stream name of the job's entry: a bundle's lane gets the ~ prefix, and an archive that has been handed to an
-- unpacker the ^ prefix.
local function slane(jk, lane)
  local r = redis.call('HMGET', jobkey(jk), 'kind', 'stage')
  if r[1] == 'bundle' then return '~' .. lane end
  if r[2] == 'unpack' then return '^' .. lane end
  return lane
end
-- stopsub tells the bundles of an archive that its attempt is over, until the next take moves the epoch on.
local function stopsub(jk)
  if redis.call('EXISTS', subkey(jk)) == 1 then redis.call('HSET', subkey(jk), 'stop', 1) end
end
local RANK = {infected = 5, rejected = 4, failed = 3, limit = 2, clean = 1}
-- ensure makes the archive's aggregate for this epoch, replacing one of an earlier attempt.
local function ensure(jk, epoch)
  local e = redis.call('HGET', subkey(jk), 'epoch')
  if e ~= tostring(epoch) then
    redis.call('DEL', subkey(jk))
    redis.call('HSET', subkey(jk), 'epoch', epoch, 'queued', 0, 'done', 0, 'walked', 0, 'stop', 0, 'first', '', 'notopened', '')
    redis.call('PEXPIRE', subkey(jk), DAY)
  end
end
-- merge adds a result to the aggregate: the better rank wins, the lower entry number on a tie.
local function merge(jk, outcome, entry, name, reasons)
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
  if replace then redis.call('HSET', sk, 'first', rank .. ' ' .. entry .. ' ' .. name) end
  if reasons ~= nil and reasons ~= '' then
    local have = redis.call('HGET', sk, 'notopened') or ''
    local seen = {}
    for w in string.gmatch(have, '[^,]+') do seen[w] = true end
    for w in string.gmatch(reasons, '[^,]+') do
      if not seen[w] then seen[w] = true; have = (have == '' and w) or (have .. ',' .. w) end
    end
    redis.call('HSET', sk, 'notopened', have)
  end
  if outcome == 'infected' or outcome == 'rejected' or outcome == 'limit' then redis.call('HSET', sk, 'stop', 1) end
end
-- rm acknowledges an entry and deletes it from its stream.
local function rm(lane, id)
  if lane ~= nil and lane ~= '' and id ~= nil and id ~= '' then
    redis.call('XACK', stream(lane), grp(lane), id)
    redis.call('XDEL', stream(lane), id)
  end
end
-- push adds a new entry for the job to its lane and records it as the job's sid.
local function push(jk, lane)
  local id = redis.call('XADD', stream(lane), '*', 'j', jk)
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
local function pending(lane)
  local s = stream(lane)
  if redis.call('EXISTS', s) == 0 then return 0 end
  for _, g in ipairs(redis.call('XINFO', 'GROUPS', s)) do
    local name, pend
    for i = 1, #g, 2 do
      if g[i] == 'name' then name = g[i + 1] elseif g[i] == 'pending' then pend = g[i + 1] end
    end
    if name == grp(lane) then return pend end
  end
  return 0
end
-- waiting counts queued and delayed jobs: the delayed set plus, for every lane,
-- the job stream's and the unpack stream's lengths less the groups' pending entries.
local function waiting()
  local n = redis.call('ZCARD', P .. 'delayed')
  for _, lane in ipairs(redis.call('SMEMBERS', P .. 'lanes')) do
    n = n + math.max(0, redis.call('XLEN', stream(lane)) - pending(lane))
    n = n + math.max(0, redis.call('XLEN', stream('^' .. lane)) - pending('^' .. lane))
  end
  return n
end
-- live is how many unpackers have beaten their heart in the last 30 seconds.
local function live()
  return redis.call('ZCOUNT', P .. 'unp', now() - 30000, '+inf')
end
`

// scriptSources maps a script's name to its body (after the prelude).
var scriptSources = map[string]string{
	// ARGV: jk consumer jobId lane repo format name version opts sealed expires queueLimit consumerLimit memoryOver scratchOver
	"admit": `
local jk, consumer, lane = ARGV[1], ARGV[2], ARGV[4]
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
  'v', 1, 'state', 'queued', 'consumer', consumer, 'jobId', ARGV[3], 'lane', lane,
  'repo', ARGV[5], 'format', ARGV[6], 'name', ARGV[7], 'version', ARGV[8], 'opts', ARGV[9],
  'sealed', ARGV[10], 'admitted', t, 'expires', ARGV[11],
  'attempts', 0, 'epoch', 0, 'yields', 0, 'lost', 0, 'sid', '', 'worker', '', 'started', 0)
redis.call('PEXPIRE', jobkey(jk), DAY)
push(jk, lane)
redis.call('ZADD', cj, t + DAY, jk)
redis.call('SADD', P .. 'lanes', lane)
if undel then
  local u = redis.call('HMGET', P .. 'undel:' .. jk, 'outcome', 'result')
  redis.call('HSET', jobkey(jk), 'outcome', u[1], 'result', u[2])
  redis.call('DEL', P .. 'undel:' .. jk, P .. 'done:' .. jk)
  return 'redelivered'
end
return 'ok'
`,
	// ARGV: jk lane entryId worker leaseMs
	"take": `
local jk, lane, id, worker = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
local r = redis.call('HMGET', jobkey(jk), 'sid', 'expires', 'consumer', 'kind', 'parent', 'pepoch')
if not r[1] then rm(lane, id) return {'gone'} end
if r[1] ~= id then rm(lane, id) return {'stale'} end
local t = now()
local exp = tonumber(r[2]) or 0
local bundle = r[4] == 'bundle'
if exp > 0 and exp <= t then
  rm(lane, id)
  redis.call('DEL', jobkey(jk))
  if not bundle then redis.call('ZREM', P .. 'cj:' .. r[3], jk) end
  return {'expired'}
end
if bundle then
  -- Its archive has ended, moved on to another attempt, or stopped: nobody wants it.
  local pe = redis.call('HGET', jobkey(r[5]), 'epoch')
  local stop = redis.call('HGET', subkey(r[5]), 'stop')
  if not pe or pe ~= r[6] or stop == '1' then
    rm(lane, id)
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
local r = redis.call('HMGET', jobkey(jk), 'lane', 'sid', 'attempts')
local a = tonumber(r[3]) - 1
if a < 0 then a = 0 end
redis.call('HSET', jobkey(jk), 'state', 'delayed', 'attempts', a, 'sid', '', 'worker', '')
redis.call('DEL', leasekey(jk))
redis.call('ZADD', P .. 'delayed', now() + tonumber(ARGV[4]), jk)
rm(slane(jk, r[1]), r[2])
return 1
`,
	// ARGV: jk worker epoch maxYields maxAttempts
	"yield": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 'not_held' end
local r = redis.call('HMGET', jobkey(jk), 'lane', 'sid', 'attempts', 'yields', 'result')
local yields = tonumber(r[4]) + 1
local attempts = tonumber(r[3])
if yields <= tonumber(ARGV[4]) then
  attempts = attempts - 1
  if attempts < 0 then attempts = 0 end
  redis.call('HSET', jobkey(jk), 'yields', yields, 'attempts', attempts)
elseif attempts >= tonumber(ARGV[5]) and (not r[5] or r[5] == '') then
  return 'exhausted'
else
  redis.call('HSET', jobkey(jk), 'yields', yields)
end
redis.call('DEL', leasekey(jk))
stopsub(jk)
local sl = slane(jk, r[1])
rm(sl, r[2])
push(jk, sl)
redis.call('HSET', jobkey(jk), 'state', 'queued', 'worker', '')
return 'requeued'
`,
	"release": `
local t = now()
local due = redis.call('ZRANGEBYSCORE', P .. 'delayed', '-inf', t, 'LIMIT', 0, 100)
local n = 0
for _, jk in ipairs(due) do
  local lane = redis.call('HGET', jobkey(jk), 'lane')
  if lane then
    push(jk, slane(jk, lane))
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
local r = redis.call('HMGET', jobkey(jk), 'lane', 'sid', 'consumer', 'outcome', 'result')
redis.call('SET', P .. 'done:' .. jk, ARGV[4], 'PX', DAY)
if ARGV[4] == 'undelivered' then
  redis.call('HSET', P .. 'undel:' .. jk, 'outcome', r[4] or '', 'result', r[5] or '')
  redis.call('PEXPIRE', P .. 'undel:' .. jk, DAY)
end
rm(slane(jk, r[1]), r[2])
redis.call('DEL', jobkey(jk), leasekey(jk), subkey(jk), bdkey(jk))
redis.call('ZREM', P .. 'cj:' .. r[3], jk)
return 1
`,
	// ARGV: jk lane entryId maxAttempts maxLost lost(1 when the holder's pod is gone)
	"requeue": `
local jk, lane, id = ARGV[1], ARGV[2], ARGV[3]
local r = redis.call('HMGET', jobkey(jk), 'sid', 'attempts', 'state', 'lost')
if not r[1] then rm(lane, id) return 'gone' end
-- An entry that is not the record's current one is stale: queueing the job again would duplicate it.
if r[1] ~= id then rm(lane, id) return 'gone' end
if redis.call('EXISTS', leasekey(jk)) == 1 then return 'live' end
if ARGV[6] == '1' then
  -- The holder's pod vanished: that is not the job's fault, so the take is given back, up to MAX_LOST times.
  local attempts = math.max(tonumber(r[2]) - 1, 0)
  local lost = (tonumber(r[4]) or 0) + 1
  redis.call('HSET', jobkey(jk), 'attempts', attempts, 'lost', lost)
  if lost >= tonumber(ARGV[5]) then return 'exhausted' end
elseif tonumber(r[2]) >= tonumber(ARGV[4]) then return 'exhausted' end
rm(lane, id)
push(jk, lane)
stopsub(jk)
redis.call('HSET', jobkey(jk), 'state', 'queued', 'worker', '')
return 'requeued'
`,
	// ARGV: jk mode(worker|reaper) worker epoch maxAttempts reason maxLost
	"bury": `
local jk = ARGV[1]
local r = redis.call('HMGET', jobkey(jk), 'lane', 'sid', 'consumer', 'state', 'attempts', 'kind', 'parent', 'pepoch', 'lost')
if not r[1] then return 0 end
if ARGV[2] == 'worker' then
  if not holds(jk, ARGV[3], ARGV[4]) then return 0 end
else
  if not (r[4] == 'running' or r[4] == 'reported' or r[4] == 'queued') then return 0 end
  if redis.call('EXISTS', leasekey(jk)) == 1 then return 0 end
  if tonumber(r[5]) < tonumber(ARGV[5]) and (tonumber(r[9]) or 0) < tonumber(ARGV[7]) then return 0 end
end
if r[6] == 'bundle' then
  -- A bundle that gave up ends as a failed result of its archive: no callback, no dead-set entry.
  local seq = redis.call('HGET', jobkey(jk), 'seq') or '0'
  rm('~' .. r[1], r[2])
  redis.call('DEL', leasekey(jk), jobkey(jk))
  local pe = redis.call('HGET', jobkey(r[7]), 'epoch')
  if pe and pe == r[8] and redis.call('HGET', subkey(r[7]), 'epoch') == r[8] then
    redis.call('HINCRBY', subkey(r[7]), 'done', 1)
    merge(r[7], 'failed', seq, ARGV[6], '')
  end
  return 1
end
rm(slane(jk, r[1]), r[2])
redis.call('DEL', leasekey(jk))
redis.call('HSET', jobkey(jk), 'state', 'dead', 'error', ARGV[6], 'sid', '', 'worker', '')
redis.call('ZADD', P .. 'dead', now(), jk)
redis.call('ZREM', P .. 'cj:' .. r[3], jk)
redis.call('PEXPIRE', jobkey(jk), 7 * DAY)
redis.call('DEL', subkey(jk), bdkey(jk))
return 1
`,
	// ARGV: jk lane entryId
	"giveback": `
local jk, lane, id = ARGV[1], ARGV[2], ARGV[3]
local sid = redis.call('HGET', jobkey(jk), 'sid')
if not sid then rm(lane, id) return 'gone' end
-- A stale entry is only removed; the current one is the record's.
if sid ~= id then rm(lane, id) return 'gone' end
rm(lane, id)
push(jk, lane)
return 'ok'
`,
	// ARGV: parent worker epoch n sha256 form sigver cleanReuseMs excepted
	"admitbundle": `
local jk, n = ARGV[1], ARGV[4]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local epoch = ARGV[3]
ensure(jk, epoch)
if redis.call('HGET', subkey(jk), 'stop') == '1' then return 0 end
-- An earlier attempt already scanned this very bundle: count it as done, queue nothing.
local kept = redis.call('HGET', bdkey(jk), n)
if kept then
  local f = {}
  for w in string.gmatch(kept, '([^' .. SEP .. ']*)' .. SEP .. '?') do f[#f + 1] = w end
  -- A detection or a rejection of the same bytes stands. A clean one stands under the verdict cache's rule: the same signature
  -- set, or, when the coverage was whole, younger than the reuse age.
  local reuse = false
  if f[1] == ARGV[5] then
    if f[2] == 'infected' or f[2] == 'rejected' then reuse = true
    elseif f[2] == 'clean' then
      if f[6] == ARGV[7] then reuse = true
      elseif (f[5] or '') == '' and tonumber(ARGV[8]) > 0 and (now() - (tonumber(f[7]) or 0)) < tonumber(ARGV[8]) then reuse = true end
    end
  end
  if reuse then
    redis.call('HINCRBY', subkey(jk), 'queued', 1)
    redis.call('HINCRBY', subkey(jk), 'done', 1)
    merge(jk, f[2], f[3], f[4], f[5] or '')
    return {'known', redis.call('HGETALL', subkey(jk))}
  end
end
local p = redis.call('HMGET', jobkey(jk), 'lane', 'expires', 'name', 'repo', 'format', 'version')
local bk = jk .. '.' .. n
local t = now()
redis.call('HSET', jobkey(bk),
  'v', 1, 'kind', 'bundle', 'parent', jk, 'pepoch', epoch, 'seq', n, 'state', 'queued', 'consumer', '', 'jobId', '', 'lane', p[1],
  'repo', p[4], 'format', p[5], 'name', p[3], 'version', p[6], 'opts', '', 'sealed', '', 'admitted', t, 'expires', p[2],
  'attempts', 0, 'epoch', 0, 'yields', 0, 'lost', 0, 'sha', ARGV[5], 'form', ARGV[6], 'exc', ARGV[9], 'sid', '', 'worker', '', 'started', 0)
redis.call('PEXPIRE', jobkey(bk), DAY)
push(bk, '~' .. p[1])
redis.call('SADD', P .. 'lanes', p[1])
redis.call('HINCRBY', subkey(jk), 'queued', 1)
return {'ok', redis.call('HGETALL', subkey(jk))}
`,
	// ARGV: parent worker epoch walked stop outcome entry name reasons
	"unpackstate": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
ensure(jk, ARGV[3])
if ARGV[4] == '1' then redis.call('HSET', subkey(jk), 'walked', 1) end
if ARGV[5] == '1' then redis.call('HSET', subkey(jk), 'stop', 1) end
if ARGV[6] ~= '' then merge(jk, ARGV[6], ARGV[7], ARGV[8], ARGV[9]) end
return redis.call('HGETALL', subkey(jk))
`,
	// ARGV: bundle worker epoch outcome entry name reasons sigver
	"bundledone": `
local bk = ARGV[1]
if not holds(bk, ARGV[2], ARGV[3]) then return 0 end
local r = redis.call('HMGET', jobkey(bk), 'lane', 'sid', 'parent', 'pepoch', 'seq', 'sha')
local jk = r[3]
local pe = redis.call('HGET', jobkey(jk), 'epoch')
if pe and (ARGV[4] == 'clean' or ARGV[4] == 'infected' or ARGV[4] == 'rejected') then
  -- The work was done whatever attempt asked for it, and a later attempt may reuse it. A failure or a limit is not kept.
  redis.call('HSET', bdkey(jk), r[5], r[6] .. SEP .. ARGV[4] .. SEP .. ARGV[5] .. SEP .. ARGV[6] .. SEP .. ARGV[7] .. SEP .. ARGV[8] .. SEP .. now())
  redis.call('PEXPIRE', bdkey(jk), DAY)
end
local live = pe and pe == r[4] and redis.call('HGET', subkey(jk), 'epoch') == r[4]
if live then
  redis.call('HINCRBY', subkey(jk), 'done', 1)
  merge(jk, ARGV[4], ARGV[5], ARGV[6], ARGV[7])
end
rm('~' .. r[1], r[2])
redis.call('DEL', leasekey(bk), jobkey(bk))
if not live then return {1} end
return {1, redis.call('HGETALL', subkey(jk))}
`,
	// ARGV: key name repository format version entry ttlMs
	"noterejection": `
local k = ARGV[1]
local t = math.floor(now() / 1000)
if redis.call('EXISTS', k) == 0 then redis.call('HSET', k, 'at', t, 'seen', 0) end
redis.call('HSET', k, 'name', ARGV[2], 'repository', ARGV[3], 'format', ARGV[4], 'version', ARGV[5], 'entry', ARGV[6], 'last', t)
redis.call('HINCRBY', k, 'seen', 1)
redis.call('PEXPIRE', k, ARGV[7])
return 1
`,
	// ARGV: jk
	"revive": `
local jk = ARGV[1]
local r = redis.call('HMGET', jobkey(jk), 'state', 'lane', 'consumer')
if r[1] ~= 'dead' then return 'notdead' end
redis.call('HSET', jobkey(jk), 'attempts', 0, 'yields', 0, 'state', 'queued', 'error', '')
push(jk, r[2])
redis.call('ZREM', P .. 'dead', jk)
redis.call('PEXPIRE', jobkey(jk), DAY)
redis.call('ZADD', P .. 'cj:' .. r[3], now() + DAY, jk)
redis.call('SADD', P .. 'lanes', r[2])
return 'ok'
`,
	// ARGV: jk worker epoch
	"handover": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
if live() == 0 then return 'none' end
local r = redis.call('HMGET', jobkey(jk), 'lane', 'sid', 'attempts')
local a = tonumber(r[3]) - 1
if a < 0 then a = 0 end
redis.call('DEL', leasekey(jk))
rm(r[1], r[2])
redis.call('HSET', jobkey(jk), 'stage', 'unpack', 'state', 'queued', 'attempts', a, 'worker', '')
push(jk, '^' .. r[1])
return 1
`,
	// ARGV: waitMs. Moves archives that have waited that long in an unpack stream, with no unpacker alive, back to their lane.
	"unpackback": `
if live() > 0 then return 0 end
local t = now()
local n = 0
for _, lane in ipairs(redis.call('SMEMBERS', P .. 'lanes')) do
  local s = stream('^' .. lane)
  if redis.call('EXISTS', s) == 1 then
    for _, e in ipairs(redis.call('XRANGE', s, '-', '+', 'COUNT', 100)) do
      local id, jk = e[1], e[2][2]
      local ms = tonumber(string.match(id, '^(%d+)'))
      if ms and t - ms >= tonumber(ARGV[1]) and redis.call('EXISTS', leasekey(jk)) == 0 then
        if redis.call('EXISTS', jobkey(jk)) == 0 then
          rm('^' .. lane, id)
        else
          rm('^' .. lane, id)
          redis.call('HSET', jobkey(jk), 'stage', '', 'state', 'queued', 'worker', '')
          push(jk, lane)
          stopsub(jk)
          n = n + 1
        end
      end
    end
  end
end
return n
`,
	// ARGV: unpacker
	"unpbeat": `
local t = now()
redis.call('ZADD', P .. 'unp', t, ARGV[1])
redis.call('ZREMRANGEBYSCORE', P .. 'unp', '-inf', t - 30000)
return 1
`,
	// ARGV: limit
	"spoollimit": `
redis.call('HSET', P .. 'spool', 'limit', ARGV[1])
return 1
`,
	// ARGV: jk worker epoch bytes. The use is the sum of the reservations, less this job's own when it is set again.
	"spoolreserve": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local limit = tonumber(redis.call('HGET', P .. 'spool', 'limit')) or 0
local own = tonumber(redis.call('HGET', P .. 'spool', 'r:' .. jk)) or 0
local use = 0
local all = redis.call('HGETALL', P .. 'spool')
for i = 1, #all, 2 do
  if string.sub(all[i], 1, 2) == 'r:' then use = use + tonumber(all[i + 1]) end
end
local want = tonumber(ARGV[4])
if use - own + want > limit then return 0 end
redis.call('HSET', P .. 'spool', 'r:' .. jk, want)
return 1
`,
	// ARGV: jk worker epoch bytes
	"spoolgrow": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local limit = tonumber(redis.call('HGET', P .. 'spool', 'limit')) or 0
local use = 0
local all = redis.call('HGETALL', P .. 'spool')
for i = 1, #all, 2 do
  if string.sub(all[i], 1, 2) == 'r:' then use = use + tonumber(all[i + 1]) end
end
local add = tonumber(ARGV[4])
if use + add > limit then return 0 end
redis.call('HINCRBY', P .. 'spool', 'r:' .. jk, add)
return 1
`,
	// ARGV: jk worker epoch bytes minimum
	"spoolshrink": `
local jk = ARGV[1]
if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
local own = tonumber(redis.call('HGET', P .. 'spool', 'r:' .. jk)) or 0
local want = math.max(own - tonumber(ARGV[4]), tonumber(ARGV[5]))
if want >= own then return 1 end
redis.call('HSET', P .. 'spool', 'r:' .. jk, want)
return 1
`,
	// ARGV: jk worker epoch ("" for the janitor, which may only free the reservation of a job whose record is gone)
	"spoolfree": `
local jk = ARGV[1]
if ARGV[3] == '' then
  if redis.call('EXISTS', jobkey(jk)) == 1 then return 0 end
else
  if not holds(jk, ARGV[2], ARGV[3]) then return 0 end
end
redis.call('HDEL', P .. 'spool', 'r:' .. jk)
return 1
`,
}
