// Fails: nothing can prove what a computed specifier loads.
const name = ['@governagents', 'policy'].join('/');
export const load = () => import(name);
