-- nocache: marks a scan's verdict as not to be cached. It may be called any number of times, in any phase.
-- KEYS: job:
if redis.call('EXISTS', KEYS[1]) == 0 then
  return 'not_found'
end
redis.call('HSET', KEYS[1], 'nocache', 1)
return 'ok'
