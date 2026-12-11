-- release: only for an undecided reserved scan. Removes the record, the adm:* entries, pw:, and idem: if it still
-- names this scan.
-- KEYS: job:, adm:all, adm:owner:, pw:, [idem:]
-- ARGV: scan id
local v = redis.call('HMGET', KEYS[1], 'phase', 'outcome')
if not v[1] then
  return 'not_found'
end
if v[2] and v[2] ~= '' then
  return 'already_decided'
end
if v[1] ~= 'reserved' then
  return 'phase'
end
redis.call('DEL', KEYS[1], KEYS[4])
redis.call('ZREM', KEYS[2], ARGV[1])
redis.call('ZREM', KEYS[3], ARGV[1])
if #KEYS == 5 and redis.call('GET', KEYS[5]) == ARGV[1] then
  redis.call('DEL', KEYS[5])
end
return 'ok'
