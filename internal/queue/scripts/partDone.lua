-- partDone: keeps the first result for a part key and counts it once; records walkDone at the end of the walk; then
-- decides the scan when it can (system design, scanning step 7).
-- KEYS: job:, part:, part:…:done, part:…:made
-- ARGV: part key, infected, pua, rejected, failed ('1' or '0'), rejection reason, result JSON, end of walk ('1' or '0')
local v = redis.call('HMGET', KEYS[1], 'phase', 'outcome')
if not v[1] then
  return 'not_found'
end
if redis.call('HSETNX', KEYS[3], ARGV[1], ARGV[7]) == 1 then
  local counters = { 'infected', 'pua', 'rejected', 'failed' }
  for k = 1, 4 do
    if ARGV[k + 1] == '1' then
      redis.call('HINCRBY', KEYS[2], counters[k], 1)
    end
  end
  if ARGV[4] == '1' and ARGV[6] ~= '' then
    redis.call('HSETNX', KEYS[2], 'reason', ARGV[6])
  end
  if string.match(ARGV[1], '^%d+$') then
    redis.call('HINCRBY', KEYS[2], 'done', 1)
  end
end
if ARGV[8] == '1' then
  redis.call('HSET', KEYS[2], 'walkDone', '1')
end
if v[1] == 'done' or (v[2] and v[2] ~= '') then
  return 'ok'
end
-- The total is the number of parts queued, each recorded in made, whatever order they were queued in.
local total = redis.call('HLEN', KEYS[4])
local p = redis.call('HMGET', KEYS[2], 'done', 'infected', 'pua', 'rejected', 'failed', 'walkDone', 'reason')
local function n(x) return tonumber(x) or 0 end
local outcome, reason = nil, ''
if n(p[2]) > 0 then
  outcome = 'infected'
elseif p[6] and n(p[1]) == total then
  if n(p[4]) > 0 then
    outcome, reason = 'rejected', p[7] or ''
  elseif n(p[5]) > 0 then
    outcome, reason = 'failed', 'part_failed'
  elseif n(p[3]) > 0 then
    outcome = 'pua'
  else
    outcome = 'clean'
  end
end
if outcome then
  redis.call('HSET', KEYS[1], 'outcome', outcome, 'reason', reason)
  return 'decided'
end
return 'ok'
