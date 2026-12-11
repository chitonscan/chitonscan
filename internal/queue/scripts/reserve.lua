-- reserve: admission. Refuses on the queue limit or the owner's share; otherwise creates the job record as reserved,
-- adds the scan to adm:all and adm:owner:{ownerId}, and, for a webhook with a jobId, sets idem:.
-- KEYS: job:, adm:all, adm:owner:, [idem:]
-- ARGV: scan id, queue limit, owner limit, now, idempotency TTL (seconds), then field, value pairs of the record
if #KEYS == 4 then
  local existing = redis.call('GET', KEYS[4])
  if existing then
    return 'duplicate:' .. existing
  end
end
if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[2]) then
  return 'refused:queue_full'
end
if redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[3]) then
  return 'refused:owner_share'
end
redis.call('HSET', KEYS[1], 'phase', 'reserved')
for i = 6, #ARGV, 2 do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
end
redis.call('ZADD', KEYS[2], ARGV[4], ARGV[1])
redis.call('ZADD', KEYS[3], ARGV[4], ARGV[1])
if #KEYS == 4 then
  redis.call('SET', KEYS[4], ARGV[1], 'EX', ARGV[5])
end
return 'ok'
