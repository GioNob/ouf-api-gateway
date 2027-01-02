local body = require('apisix.core').request.get_body(262144)
if not body or #body > 262144 then return ngx.exit(413) end
local json = require('cjson.safe')
local command = json.decode(body)
local function closed(value, fields)
    if type(value) ~= 'table' then return false end
    for key in pairs(value) do if not fields[key] then return false end end
    return true
end
local function hash(value)
    return type(value) == 'string' and #value == 71 and value:match('^sha256:[0-9a-f]+$')
end
local function integer(value, minimum, maximum)
    return type(value) == 'number' and value >= minimum and value <= maximum and value % 1 == 0
end
local function uuid(value)
    return type(value) == 'string' and #value == 36
        and value:match('^%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x$')
end
if not closed(command, {contract=true, configurationHash=true, expectedVersion=true,
        commandKey=true, complete=true, columns=true})
    or command.contract ~= 'ouf.csv-meaning-selection.v1' or not hash(command.configurationHash)
    or not integer(command.expectedVersion, 1, 9007199254740991) or not uuid(command.commandKey)
    or type(command.complete) ~= 'boolean' or type(command.columns) ~= 'table'
    or #command.columns < 1 or #command.columns > 1024
    or not unique_members(json, body, nil, true) then return ngx.exit(422) end
local previous = -1
local fields = {ordinal=true, action=true, optionId=true, open=true, checked=true}
for _, choice in ipairs(command.columns) do
    if not closed(choice, fields) or not integer(choice.ordinal, previous + 1, 1023)
        or type(choice.open) ~= 'boolean' or type(choice.checked) ~= 'boolean'
        or (choice.action == 'SELECT' and not hash(choice.optionId))
        or (choice.action ~= 'SELECT' and (choice.optionId ~= nil
            or (choice.action ~= 'KEEP' and choice.action ~= 'EXCLUDE'))) then return ngx.exit(422) end
    previous = choice.ordinal
end
