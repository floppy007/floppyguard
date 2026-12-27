import _ from "lodash";

const errs = {
	PermissionError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message || "Permission Denied";
		this.public = true;
		this.status = 403;
	},

	ItemNotFoundError: function (id, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = "Not Found";
		if (id) {
			this.message = `Not Found - ${id}`;
		}
		this.public = true;
		this.status = 404;
	},

	AuthError: function (message, messageI18n, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message;
		this.message_i18n = messageI18n;
		this.public = true;
		this.status = 400;
	},

	// Token no longer usable (expired, malformed, foreign key, user disabled/deleted).
	// 401 makes the SPA drop the stored token (base.ts). Login failures stay AuthError (400).
	UnauthorizedError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message || "Unauthorized";
		this.public = true;
		this.status = 401;
	},

	// Token issued before the account's last password change (lib/access.js). 401 like
	// UnauthorizedError so the SPA drops the dead token and shows the login page.
	TokenRevokedError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message || "Token was issued before the password was changed";
		this.public = true;
		this.status = 401;
	},

	InternalValidationError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message;
		this.status = 400;
		this.public = false;
	},

	ConfigurationError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message;
		this.status = 400;
		this.public = true;
	},

	ValidationError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message;
		this.public = true;
		this.status = 400;
	},

	AssertionFailedError: function (message, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = message;
		this.public = false;
		this.status = 400;
	},

	CommandError: function (stdErr, code, previous) {
		Error.captureStackTrace(this, this.constructor);
		this.name = this.constructor.name;
		this.previous = previous;
		this.message = stdErr;
		this.code = code;
		this.public = false;
	},
};

_.forEach(errs, (err) => {
	err.prototype = Object.create(Error.prototype);
});

export default errs;
