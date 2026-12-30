import { IconAlertTriangle, IconCheck, IconCopy } from "@tabler/icons-react";
import { useQueryClient } from "@tanstack/react-query";
import cn from "classnames";
import EasyModal, { type InnerModalProps } from "ez-modal-react";
import { type FormEvent, Fragment, useRef, useState } from "react";
import { Alert } from "react-bootstrap";
import Modal from "react-bootstrap/Modal";
import {
	API_KEY_SECTIONS,
	type ApiKeyLevel,
	type ApiKeyPermissions,
	type ApiKeySection,
	type ApiKeyVisibility,
	createApiKey,
} from "src/api/backend";
import { Button, Loading } from "src/components";
import { useUser } from "src/hooks";
import { API_KEYS_QUERY_KEY } from "src/hooks/useApiKeys";
import { intl, T } from "src/locale";
import {
	API_KEY_LEVELS,
	API_KEY_SECTION_LABELS,
	endOfLocalDay,
	grantedSections,
	isIpOrNetwork,
	levelAllowed,
	localToday,
	maxApiKeyPermissions,
	noApiKeyPermissions,
	splitAllowedIps,
	visibilityAllowed,
} from "src/modules/ApiKeys";
import { copyText } from "src/modules/clipboard";
import styles from "./ApiKeyModal.module.css";

const MAX_ALLOWED_IPS = 20;
// The database keeps 32 bit Unix seconds, they end on 19 January 2038 03:14 UTC. This day ends before that in every time zone.
const LAST_EXPIRY_DAY = "2038-01-17";
const VISIBILITIES: ApiKeyVisibility[] = ["user", "all"];

const showApiKeyModal = () => {
	EasyModal.show(ApiKeyModal);
};

const t = (id: string, values?: Record<string, string | number>) => intl.formatMessage({ id }, values);

type FieldErrors = Partial<Record<"name" | "permissions" | "expires" | "allowedIps", string>>;
type CopyState = "idle" | "copied" | "failed";

const ApiKeyModal = EasyModal.create(({ visible, remove }: InnerModalProps) => {
	const queryClient = useQueryClient();
	const { data: me, isLoading, error: meError } = useUser("me");

	const [name, setName] = useState("");
	const [permissions, setPermissions] = useState<ApiKeyPermissions>(noApiKeyPermissions);
	const [expires, setExpires] = useState("");
	const [allowedIps, setAllowedIps] = useState("");
	const [errors, setErrors] = useState<FieldErrors>({});
	const [submitError, setSubmitError] = useState<string | null>(null);
	const [isSubmitting, setIsSubmitting] = useState(false);

	// The key exists only here, in the state of this open dialog: not in the query
	// cache, not in storage. Closing the dialog drops it for good.
	const [createdKey, setCreatedKey] = useState<string | null>(null);
	const [copyState, setCopyState] = useState<CopyState>("idle");
	const keyRef = useRef<HTMLDivElement | null>(null);

	const max = maxApiKeyPermissions(me);
	const limited = API_KEY_SECTIONS.some((section) => max[section] !== "manage") || max.visibility !== "all";

	const close = () => {
		setCreatedKey(null);
		remove();
	};

	const validate = (): { errors: FieldErrors; expiresOn: number | null; ips: string[] } => {
		const found: FieldErrors = {};
		if (!name.trim()) {
			found.name = t("api-keys.error.name");
		}
		if (grantedSections(permissions).length === 0) {
			found.permissions = t("api-keys.error.permissions");
		}
		let expiresOn: number | null = null;
		if (expires) {
			expiresOn = endOfLocalDay(expires);
			if (expiresOn === null || expiresOn <= Date.now() / 1000 || expires > LAST_EXPIRY_DAY) {
				found.expires = t("api-keys.error.expires", {
					max: intl.formatDate(`${LAST_EXPIRY_DAY}T12:00:00`, { dateStyle: "medium" }),
				});
			}
		}
		const ips = splitAllowedIps(allowedIps);
		const badIp = ips.find((entry) => !isIpOrNetwork(entry));
		if (badIp !== undefined) {
			found.allowedIps = t("api-keys.error.ip", { entry: badIp });
		} else if (ips.length > MAX_ALLOWED_IPS) {
			found.allowedIps = t("api-keys.error.ip-count", { max: MAX_ALLOWED_IPS });
		}
		return { errors: found, expiresOn, ips };
	};

	const onSubmit = async (event: FormEvent) => {
		event.preventDefault();
		if (isSubmitting) return;
		const checked = validate();
		setErrors(checked.errors);
		setSubmitError(null);
		if (Object.keys(checked.errors).length) return;

		setIsSubmitting(true);
		try {
			const created = await createApiKey({
				name: name.trim(),
				permissions,
				expiresOn: checked.expiresOn,
				allowedIps: checked.ips,
			});
			setCreatedKey(created.key);
			queryClient.invalidateQueries({ queryKey: API_KEYS_QUERY_KEY });
			queryClient.invalidateQueries({ queryKey: ["audit-logs"] });
		} catch (err) {
			setSubmitError(err instanceof Error ? err.message : String(err));
		}
		setIsSubmitting(false);
	};

	const onCopy = async () => {
		if (!createdKey) return;
		if (await copyText(createdKey)) {
			setCopyState("copied");
			return;
		}
		// Mark the key so Ctrl+C works
		setCopyState("failed");
		if (keyRef.current) {
			const range = document.createRange();
			range.selectNodeContents(keyRef.current);
			const selection = window.getSelection();
			selection?.removeAllRanges();
			selection?.addRange(range);
		}
	};

	const radioClasses = (active: boolean) => cn("btn", active ? styles.active : null, { active, "bg-primary-lt": active });

	const levelButtons = (section: ApiKeySection) => (
		<div
			className="row g-2 align-items-center mb-2"
			role="radiogroup"
			aria-labelledby={`api-key-${section}-label`}
		>
			<div className="col-sm-4" id={`api-key-${section}-label`}>
				<T id={API_KEY_SECTION_LABELS[section]} />
			</div>
			<div className="col-sm-8">
				<div className="btn-group w-100">
					{API_KEY_LEVELS.map((level: ApiKeyLevel) => (
						<Fragment key={level}>
							<input
								type="radio"
								className="btn-check"
								name={`api-key-${section}`}
								id={`api-key-${section}-${level}`}
								autoComplete="off"
								value={level}
								checked={permissions[section] === level}
								disabled={!levelAllowed(level, max[section])}
								onChange={() => setPermissions((current) => ({ ...current, [section]: level }))}
							/>
							<label
								htmlFor={`api-key-${section}-${level}`}
								className={radioClasses(permissions[section] === level)}
							>
								<T id={`api-keys.level.${level}`} />
							</label>
						</Fragment>
					))}
				</div>
			</div>
		</div>
	);

	if (createdKey) {
		// No close button in the header, no Esc, no click beside the dialog: the key
		// is gone once this view closes, so only the explicit button ends it.
		return (
			<Modal show={visible} onHide={close} backdrop="static" keyboard={false}>
				<Modal.Header>
					<Modal.Title>
						<T id="api-keys.created.title" />
					</Modal.Title>
				</Modal.Header>
				<Modal.Body>
					<Alert variant="warning">
						<div className="d-flex gap-2">
							<IconAlertTriangle size={20} className="text-warning flex-shrink-0 mt-1" />
							<div className="text-body">
								<div className="fw-bold">
									<T id="api-keys.created.once" />
								</div>
								<div className="mt-1">
									<T id="api-keys.created.once-hint" />
								</div>
							</div>
						</div>
					</Alert>
					<div className="form-label" id="api-key-created-label">
						<T id="api-keys.created.label" data={{ name: name.trim() }} />
					</div>
					<div
						ref={keyRef}
						role="textbox"
						aria-readonly="true"
						aria-labelledby="api-key-created-label"
						tabIndex={0}
						className={cn("form-control font-monospace mb-2", styles.key)}
						data-testid="api-key-value"
					>
						{createdKey}
					</div>
					<Button actionType="primary" onClick={onCopy}>
						{copyState === "copied" ? (
							<IconCheck size={16} className="me-1" />
						) : (
							<IconCopy size={16} className="me-1" />
						)}
						<T id={copyState === "copied" ? "api-keys.created.copied" : "api-keys.created.copy"} />
					</Button>
					<div className="form-hint mt-2" role="status" aria-live="polite">
						{copyState === "copied" ? <T id="api-keys.created.copied-hint" /> : null}
						{copyState === "failed" ? (
							<span className="text-danger">
								<T id="api-keys.created.copy-failed" />
							</span>
						) : null}
					</div>
					<div className="form-hint mt-3">
						<T id="api-keys.created.usage" />
						<code className="d-block mt-1">Authorization: Bearer fgk_…</code>
					</div>
				</Modal.Body>
				<Modal.Footer>
					<Button className="ms-auto" onClick={close}>
						<T id="api-keys.created.close" />
					</Button>
				</Modal.Footer>
			</Modal>
		);
	}

	return (
		// Closing while the key is being created would lose the only answer that contains it
		<Modal show={visible} onHide={close} backdrop={isSubmitting ? "static" : true} keyboard={!isSubmitting}>
			{!isLoading && !me && (
				<Alert variant="danger" className="m-3">
					{meError?.message || "Unknown error"}
				</Alert>
			)}
			{isLoading && <Loading noLogo />}
			{!isLoading && me && (
				<form onSubmit={onSubmit} noValidate>
					<Modal.Header closeButton={!isSubmitting}>
						<Modal.Title>
							<T id="api-keys.add" />
						</Modal.Title>
					</Modal.Header>
					<Modal.Body>
						<Alert variant="danger" show={!!submitError} onClose={() => setSubmitError(null)} dismissible>
							{submitError}
						</Alert>

						<div className="mb-4">
							<label className="form-label required" htmlFor="api-key-name">
								<T id="column.name" />
							</label>
							<input
								id="api-key-name"
								type="text"
								className={cn("form-control", { "is-invalid": errors.name })}
								maxLength={100}
								autoComplete="off"
								placeholder={t("api-keys.name.placeholder")}
								aria-describedby={errors.name ? "api-key-name-error" : undefined}
								aria-invalid={errors.name ? true : undefined}
								value={name}
								onChange={(e) => setName(e.target.value)}
							/>
							{errors.name ? (
								<div className="invalid-feedback" id="api-key-name-error">
									{errors.name}
								</div>
							) : null}
						</div>

						<div className="mb-4">
							<div className="form-label mb-1">
								<T id="api-keys.permissions" />
							</div>
							<div className="form-hint mb-3">
								<T id={limited ? "api-keys.permissions.hint-limited" : "api-keys.permissions.hint"} />
							</div>
							{API_KEY_SECTIONS.map((section) => (
								<div key={section}>{levelButtons(section)}</div>
							))}
							{errors.permissions ? (
								<div className="text-danger small mt-2" role="alert">
									{errors.permissions}
								</div>
							) : null}
						</div>

						<div className="mb-4" role="radiogroup" aria-labelledby="api-key-visibility-label">
							<div className="form-label" id="api-key-visibility-label">
								<T id="api-keys.visibility" />
							</div>
							<div className="btn-group w-100">
								{VISIBILITIES.map((visibility) => (
									<Fragment key={visibility}>
										<input
											type="radio"
											className="btn-check"
											name="api-key-visibility"
											id={`api-key-visibility-${visibility}`}
											autoComplete="off"
											value={visibility}
											checked={permissions.visibility === visibility}
											disabled={!visibilityAllowed(visibility, max.visibility)}
											onChange={() => setPermissions((current) => ({ ...current, visibility }))}
										/>
										<label
											htmlFor={`api-key-visibility-${visibility}`}
											className={radioClasses(permissions.visibility === visibility)}
										>
											<T id={`api-keys.visibility.${visibility}`} />
										</label>
									</Fragment>
								))}
							</div>
						</div>

						<div className="mb-4">
							<label className="form-label" htmlFor="api-key-expires">
								<T id="api-keys.expires" />
							</label>
							<input
								id="api-key-expires"
								type="date"
								className={cn("form-control", { "is-invalid": errors.expires })}
								min={localToday()}
								max={LAST_EXPIRY_DAY}
								aria-describedby={cn("api-key-expires-hint", { "api-key-expires-error": errors.expires })}
								aria-invalid={errors.expires ? true : undefined}
								value={expires}
								onChange={(e) => setExpires(e.target.value)}
							/>
							{errors.expires ? (
								<div className="invalid-feedback" id="api-key-expires-error">
									{errors.expires}
								</div>
							) : null}
							<div className="form-hint" id="api-key-expires-hint">
								<T id="api-keys.expires.hint" />
							</div>
						</div>

						<div>
							<label className="form-label" htmlFor="api-key-ips">
								<T id="api-keys.ip-binding" />
							</label>
							<input
								id="api-key-ips"
								type="text"
								className={cn("form-control", { "is-invalid": errors.allowedIps })}
								autoComplete="off"
								spellCheck={false}
								placeholder="10.0.0.5, 192.168.1.0/24"
								aria-describedby={cn("api-key-ips-hint", { "api-key-ips-error": errors.allowedIps })}
								aria-invalid={errors.allowedIps ? true : undefined}
								value={allowedIps}
								onChange={(e) => setAllowedIps(e.target.value)}
							/>
							{errors.allowedIps ? (
								<div className="invalid-feedback" id="api-key-ips-error">
									{errors.allowedIps}
								</div>
							) : null}
							<div className="form-hint" id="api-key-ips-hint">
								<T id="api-keys.ip-binding.hint" />
							</div>
						</div>
					</Modal.Body>
					<Modal.Footer>
						<Button onClick={close} disabled={isSubmitting}>
							<T id="cancel" />
						</Button>
						<Button
							type="submit"
							actionType="primary"
							className="ms-auto"
							isLoading={isSubmitting}
							disabled={isSubmitting}
						>
							<T id="api-keys.create" />
						</Button>
					</Modal.Footer>
				</form>
			)}
		</Modal>
	);
});

export { showApiKeyModal };
