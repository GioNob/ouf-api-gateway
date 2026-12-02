-- Sealed installation paths are prepended by the materializer.
local ffi = require('ffi')
ffi.cdef[[
    void *opendir(const char *name);
    int dirfd(void *dir);
    int closedir(void *dir);
    int flock(int fd, int operation);
    int open(const char *pathname, int flags, ...);
    long pread(int fd, void *buf, unsigned long count, long offset);
    int fsync(int fd);
    int close(int fd);
]]
local C = ffi.C
local READ_NONBLOCK, READ_WRITE = 2048, 2 -- Linux O_NONBLOCK, O_RDWR
local LOCK_EX_NONBLOCK, WOULD_BLOCK = 6, 11 -- Linux LOCK_EX|LOCK_NB, EWOULDBLOCK

local function read_bounded(path, maximum)
    local fd = C.open(path, READ_NONBLOCK)
    if fd < 0 then return nil end
    local buffer = ffi.new('char[?]', maximum + 1)
    local size = C.pread(fd, buffer, maximum + 1, 0)
    if C.close(fd) ~= 0 or size < 0 or size > maximum then return nil end
    return ffi.string(buffer, size)
end

-- Accept precisely two JSON integer fields. Matching the tokens before tonumber
-- avoids duplicate fields, coercion and rounded decimal or exponential literals.
local ws = '[ \t\r\n]*'
local count_field = '"count"' .. ws .. ':' .. ws .. '([1-9][0-9]*)'
local window_field = '"timeWindowSeconds"' .. ws .. ':' .. ws .. '([1-9][0-9]*)'
local function fields(first, second)
    return '^' .. ws .. '{' .. ws .. first .. ws .. ',' .. ws .. second .. ws .. '}' .. ws .. '$'
end
local count_first = fields(count_field, window_field)
local window_first = fields(window_field, count_field)

local function read_quota()
    local data = read_bounded(RATE_FILE, 128)
    if not data then return nil end
    local count, window = data:match(count_first)
    if not count then window, count = data:match(window_first) end
    count, window = tonumber(count), tonumber(window)
    if not count or count > 1000 or window > 3600 then return nil end
    return count, window
end

if not STATE_PATH then
    return function(conf, ctx)
        local count, window = read_quota()
        if not count then return 503 end
        ctx.var.ouf_provider_quota_count = tostring(count)
        ctx.var.ouf_provider_quota_window = tostring(window)
    end
end

local STATE_FILE = STATE_PATH .. '/window'
local NEXT_FILE = STATE_PATH .. '/window.next'

local function persist(dir_fd, deadline, used)
    local next_file = io.open(NEXT_FILE, 'wb')
    if not next_file then return false end
    local written = next_file:write(string.format('%.0f %d\n', deadline, used))
    if not next_file:close() or not written then return false end
    local fd = C.open(NEXT_FILE, READ_WRITE)
    if fd < 0 then return false end
    local synced = C.fsync(fd) == 0
    if C.close(fd) ~= 0 or not synced then return false end
    return os.rename(NEXT_FILE, STATE_FILE) and C.fsync(dir_fd) == 0
end

local function reserve(dir_fd)
    local count, window = read_quota()
    if not count then return 503 end
    local data = read_bounded(STATE_FILE, 32)
    if not data then return 503 end
    local deadline, used = data:match('^(%d+) (%d+)\n$')
    deadline, used = tonumber(deadline), tonumber(used)
    if not deadline or deadline > 999999999999999 or used > 1000
        or (deadline == 0) ~= (used == 0) then return 503 end

    ngx.update_time()
    local now = math.floor(ngx.now() * 1000)
    if deadline - now > 3600000 then return 503 end
    if now >= deadline then
        deadline, used = now + window * 1000, 0
    end
    -- A quota publication applies the new count immediately, without erasing
    -- usage. The new duration takes effect at the start of the next window.
    if used >= count then return 429, math.ceil((deadline - now) / 1000) end
    if not persist(dir_fd, deadline, used + 1) then return 503 end
end

return function(conf, ctx)
    -- Workers in the replica open the same pre-provisioned directory inode per
    -- route. The lock survives file replacement and is released on exit.
    ngx.update_time()
    local stop_waiting = ngx.now() + 0.020
    for attempt = 1, 21 do
        local dir = C.opendir(STATE_PATH)
        if dir == nil then return 503 end
        local fd = C.dirfd(dir)
        if C.flock(fd, LOCK_EX_NONBLOCK) == 0 then
            local ok, status, retry = pcall(reserve, fd)
            C.closedir(dir)
            if not ok then return 503 end
            if retry then ngx.header['Retry-After'] = tostring(retry) end
            return status
        end
        local err = ffi.errno()
        C.closedir(dir)
        ngx.update_time()
        if err ~= WOULD_BLOCK or attempt == 21 or ngx.now() >= stop_waiting then return 503 end
        ngx.sleep(0.001)
    end
end
