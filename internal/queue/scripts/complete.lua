-- complete: sets the phase to done, deletes pw:, removes the scan from adm:*, and keeps the scan's keys for 24 hours.
-- KEYS: job:, adm:all, adm:owner:, pw:, part:, part:…:made, part:…:done
-- ARGV: scan id, how long to keep the keys (seconds)
if redis.call('EXISTS', KEYS[1]) == 0 then
  return 'not_found'
end
redis.call('HSET', KEYS[1], 'phase', 'done')
redis.call('DEL', KEYS[4])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('ZREM', KEYS[3], ARGV[1])
for _, k in ipairs({ KEYS[1], KEYS[5], KEYS[6], KEYS[7] }) do
  redis.call('EXPIRE', k, ARGV[2])
end
return 'ok'
