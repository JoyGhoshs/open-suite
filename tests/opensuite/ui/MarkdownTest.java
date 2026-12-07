package opensuite.ui;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

public final class MarkdownTest {
    public void run() {
        Harness.suite("markdown rendering");
        Harness.test("a pipe table becomes an html table", () -> {
            String html = Markdown.toHtml("| A | B |\n|---|---|\n| 1 | 2 |\n");
            Expect.isTrue(html.contains("<table"), "table element");
            Expect.isTrue(html.contains("<th") && html.contains("<td"), "header and body cells");
            Expect.isTrue(!html.contains("|---"), "no raw separator row");
        });
        Harness.test("model html is escaped, never passed through", () -> {
            String html = Markdown.toHtml("<script>alert(1)</script> and <img src=x onerror=y>");
            Expect.isTrue(!html.contains("<script"), "script escaped");
            Expect.isTrue(!html.contains("<img"), "image escaped");
        });
        Harness.test("lists, emphasis, code and headings render", () -> {
            String html = Markdown.toHtml("# Title\n\n- one\n- **two**\n\n1. first\n2. second\n\n`code` and *soft*\n\n```\nraw <b>\n```\n");
            Expect.isTrue(html.contains("<h"), "heading");
            Expect.isTrue(html.contains("<ul>") && html.contains("<ol>"), "both list kinds");
            Expect.isTrue(html.contains("<b>two</b>") || html.contains("<strong>two</strong>"), "bold");
            Expect.isTrue(html.contains("raw &lt;b&gt;"), "code block content escaped");
        });
        Harness.test("only http and https links are made clickable", () -> {
            String html = Markdown.toHtml("[ok](https://example.com) [bad](javascript:alert(1)) ![pic](http://x/y.png)");
            Expect.isTrue(html.contains("href=\"https://example.com\""), "https link kept");
            Expect.isTrue(!html.contains("javascript:alert(1)\""), "script link not an href");
            Expect.isTrue(!html.contains("<img"), "no images");
        });
    }
}
