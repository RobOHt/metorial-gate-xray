// Outpost's file based credential store is the only code that needs these, and the page never uses it.
const unavailable = (): never => {
  throw new Error('Not available in the browser');
};
export const dirname = unavailable;
export const mkdir = unavailable;
export const readFile = unavailable;
export const rm = unavailable;
export const writeFile = unavailable;
