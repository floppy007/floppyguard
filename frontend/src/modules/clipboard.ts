/** Clipboard fallback for non-secure contexts: select a temporary textarea and execCommand("copy"). */
function copyTextFallback(text: string): boolean {
	const area = document.createElement("textarea");
	area.value = text;
	area.setAttribute("readonly", "");
	area.style.position = "fixed";
	area.style.opacity = "0";
	document.body.appendChild(area);
	area.select();
	let ok = false;
	try {
		ok = document.execCommand("copy");
	} catch {
		ok = false;
	}
	document.body.removeChild(area);
	return ok;
}

/**
 * Copies text to the clipboard and reports whether it worked.
 * navigator.clipboard only exists in a secure context (not on http://<hub>:81).
 */
export async function copyText(text: string): Promise<boolean> {
	if (navigator.clipboard?.writeText) {
		try {
			await navigator.clipboard.writeText(text);
			return true;
		} catch {
			// e.g. permission denied: try the fallback
		}
	}
	return copyTextFallback(text);
}
