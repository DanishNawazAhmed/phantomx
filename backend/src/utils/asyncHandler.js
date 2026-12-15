/**
 * Wrap an async Express 4 handler so a rejected promise reaches the
 * centralized error middleware instead of crashing the process.
 */
export const asyncHandler = (fn) => (req, res, next) => {
  Promise.resolve()
    .then(() => fn(req, res, next))
    .catch(next);
};
