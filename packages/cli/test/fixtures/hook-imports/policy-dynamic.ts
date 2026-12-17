// Fails: a lazy import() inside the hook graph still loads Cedar when it runs.
export const load = () => import('@governagents/policy');
