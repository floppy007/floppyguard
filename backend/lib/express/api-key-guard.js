import { isApiKey, pathAllowedForApiKey } from "../api-key.js";
import errs from "../error.js";

/**
 * Keeps API keys inside the paths they can have rights for. Runs once for the
 * whole app, right after jwt(), so that a route without its own permission
 * check is not open to keys.
 */
export default () => (req, res, next) => {
	if (!isApiKey(res.locals.token) || pathAllowedForApiKey(req.method, req.path)) {
		return next();
	}
	next(new errs.PermissionError("Not available for API keys"));
};
