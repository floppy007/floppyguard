import Access from "../access.js";
import { isApiKey } from "../api-key.js";
import errs from "../error.js";

export default () => {
	return async (req, res, next) => {
		try {
			res.locals.access = null;
			const access = new Access(res.locals.token || null, req.ip);
			await access.load();
			res.locals.access = access;
			next();
		} catch (err) {
			// The key could not be checked (database down): that is not a bad key
			if (isApiKey(res.locals.token) && !(err instanceof errs.AuthError)) return next(err);
			// Expired, malformed or foreign-key-signed token -> 401 so the SPA drops it (base.ts logoutOn401)
			next(new errs.UnauthorizedError(err instanceof errs.AuthError ? err.message : "Invalid token", err));
		}
	};
};
