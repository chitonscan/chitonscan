-- setPhase: moves the phase, only from the expected phase and with no outcome, writing the fields that go with the
-- move. An upload's hashes and size are written whenever the record exists, move or no move. Leaving a password wait
-- stores pw:.
-- KEYS: job:, pw:
-- ARGV: from, to, password ('' for none), n, then n field, value pairs written always, then the move's field, value
-- pairs
local v = redis.call('HMGET', KEYS[1], 'phase', 'outcome')
if not v[1] then
  return 'not_found'
end
local n = tonumber(ARGV[4])
local i = 5
for _ = 1, n do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
  i = i + 2
end
if v[1] == 'done' or (v[2] and v[2] ~= '') then
  return 'already_decided'
end
if v[1] ~= ARGV[1] then
  return 'phase'
end
redis.call('HSET', KEYS[1], 'phase', ARGV[2])
while i <= #ARGV do
  redis.call('HSET', KEYS[1], ARGV[i], ARGV[i + 1])
  i = i + 2
end
if ARGV[3] ~= '' then
  redis.call('SET', KEYS[2], ARGV[3])
end
return 'ok'
