-- decide: sets outcome and reason, only if no outcome is set and the scan is not done.
-- KEYS: job:
-- ARGV: outcome, reason
local v = redis.call('HMGET', KEYS[1], 'phase', 'outcome')
if not v[1] then
  return 'not_found'
end
if v[1] == 'done' or (v[2] and v[2] ~= '') then
  return 'already_decided'
end
redis.call('HSET', KEYS[1], 'outcome', ARGV[1], 'reason', ARGV[2])
return 'ok'
