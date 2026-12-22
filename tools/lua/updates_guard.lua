local labels = ctx.matched_route.value.labels
if p.tenant ~= labels['ouf-update-tenant'] or not scope_has(roles, labels['ouf-update-reader'])
    or not scope_has(p.scope, binding.scope) or scope_has(p.scope, 'ouf.updates.confirm') then return fail(403) end
if binding.operation == 'COMMAND' and (type(e.Arguments) ~= 'table'
    or not text(e.Arguments.commandKey) or e.Arguments.commandKey ~= e.IdempotencyKey) then return fail(409) end
p.scope = binding.scope
