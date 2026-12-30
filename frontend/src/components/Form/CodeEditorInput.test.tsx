import CodeEditor from "@uiw/react-textarea-code-editor/nohighlight";
import { cleanup, render } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";

afterEach(cleanup);

// The editor runs its content through parse5, which threw on two consecutive low surrogates
// before 8.1.1 (GHSA-wp8c-jm64-5g84) and took the whole page down.
describe("code editor input", () => {
	it("renders two consecutive low surrogates without crashing", () => {
		const { container } = render(<CodeEditor language="nginx" value={"# \uDC00\uDC00\nreturn 200;"} readOnly />);
		expect(container.querySelector("textarea")?.value).toContain("return 200;");
		expect(container.querySelector("pre")?.textContent).toContain("return 200;");
	});

	it("shows markup in the content as text", () => {
		const { container } = render(<CodeEditor language="nginx" value={'<img src=x onerror="alert(1)">'} readOnly />);
		expect(container.querySelector("img")).toBeNull();
		expect(container.querySelector("pre")?.textContent).toContain("<img src=x");
	});
});
