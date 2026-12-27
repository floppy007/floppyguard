import express from "express";
import internalApiKey from "../internal/api-key.js";
import errs from "../lib/error.js";
import jwtdecode from "../lib/express/jwt-decode.js";
import rateLimit from "../lib/express/rate-limit.js";
import createRoute from "../lib/express/route.js";
import apiValidator from "../lib/validator/api.js";
import { getValidationSchema } from "../schema/index.js";

// Personal API keys. Every logged-in user manages the own keys, admins see and
// revoke all of them (checked in internal/api-key.js, hence no admin guard).
const router = express.Router({ caseSensitive: true, strict: true, mergeParams: true });
router.use(jwtdecode());

const route = createRoute(router);
const createLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 30, bucket: "api-key-create" });

/** GET /api/api-keys */
route(["", "/"], { get: (_req, res) => internalApiKey.getAll(res.locals.access) }, { admin: false });

/** POST /api/api-keys → the only answer that contains the key */
route(
	["", "/"],
	{
		post: async (req, res) => {
			const data = await apiValidator(getValidationSchema("/api-keys", "post"), req.body);
			return internalApiKey.create(res.locals.access, data);
		},
	},
	{ admin: false, limiter: createLimiter },
);

/** DELETE /api/api-keys/:id → revoke */
route(
	"/:id",
	{
		delete: (req, res) => {
			if (!/^[1-9]\d{0,9}$/.test(req.params.id)) throw new errs.ValidationError("invalid id");
			return internalApiKey.revoke(res.locals.access, Number(req.params.id));
		},
	},
	{ admin: false },
);

export default router;
