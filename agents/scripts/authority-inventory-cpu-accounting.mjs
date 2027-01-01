// Internal helper for parsed synthetic data. Domain IDs and settlement claims
// are supplied by the fixture. This module does not authenticate OS evidence.
const roles = ['workload', 'supervision', 'evidence'];
const own = (value, keys) =>
  value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const uint = value => Number.isSafeInteger(value) && value >= 0;
const validPath = value => typeof value === 'string' && value.length <= 256 &&
  /^\/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*\/)*[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(value);
const validInstance = value => typeof value === 'string' && /^[a-z0-9_-]{1,64}$/.test(value);

export function validCpuDomainPlan(plan) {
  if (!own(plan, roles)) return false;

  const paths = new Set();
  const instances = new Set();
  for (const role of roles) {
    const domain = plan[role];
    if (!own(domain, ['path', 'instance']) ||
        !validPath(domain.path) || !validInstance(domain.instance) ||
        instances.has(domain.instance) ||
        [...paths].some(path =>
          domain.path === path || domain.path.startsWith(path + '/') ||
          path.startsWith(domain.path + '/'))) return false;
    paths.add(domain.path);
    instances.add(domain.instance);
  }

  return true;
}

export function matchesCpuDomainPlan(plan, original) {
  return validCpuDomainPlan(plan) && validCpuDomainPlan(original) &&
    roles.every(role => plan[role].path === original[role].path &&
      plan[role].instance === original[role].instance);
}

export function validCpuSnapshots(plan, snapshots, atMs) {
  return own(snapshots, roles) && roles.every(role => {
    const { path, instance } = plan[role];
    const snapshot = snapshots[role];
    return own(snapshot, ['path', 'instance', 'usageUsec', 'empty', 'atMs']) &&
      snapshot.path === path && snapshot.instance === instance &&
      uint(snapshot.usageUsec) && snapshot.empty === true && snapshot.atMs === atMs;
  });
}

export function settledCpuUsec(before, after) {
  let total = 0;
  for (const role of roles) {
    const delta = after[role].usageUsec - before[role].usageUsec;
    if (delta < 0 || delta > Number.MAX_SAFE_INTEGER - total) return null;
    total += delta;
  }
  return total;
}
