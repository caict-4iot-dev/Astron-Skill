export function redactSecrets(value, secrets) {
    const selected = secrets.filter(Boolean).sort((a, b) => b.length - a.length);
    function visit(item) {
        if (typeof item === 'string')
            return selected.reduce((output, secret) => output.split(secret).join('[REDACTED]'), item);
        if (Array.isArray(item))
            return item.map(visit);
        if (item && typeof item === 'object')
            return Object.fromEntries(Object.entries(item).map(([key, entry]) => [String(visit(key)), visit(entry)]));
        return item;
    }
    return visit(value);
}
