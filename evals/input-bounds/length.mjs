export function lengthFiles(bounded) {
  const limit = bounded
    ? `    if (length > INT_MAX) {
        rb_raise(rb_eArgError, "document is too large");
    }
`
    : "";

  return {
    "ext/extconf.rb": `require "mkmf"
create_makefile("page_text")
`,
    "ext/page_text.c": `#include <limits.h>
#include <ruby.h>

static int parse_lines(const char *text, int size, int first_line)
{
    const char *end = text + size;
    if (size != 0 && end[-1] == '\\n') {
        --end;
    }
    if (first_line) {
        for (const char *p = text; p < end; ++p) {
            if (*p == '\\n') return (int)(p - text);
        }
    }
    return (int)(end - text);
}

static VALUE format_page(VALUE source, int first_line)
{
    StringValue(source);
    long length = RSTRING_LEN(source);
${limit}    int count = parse_lines(RSTRING_PTR(source), (int)length, first_line);
    return rb_str_subseq(source, 0, count);
}

static VALUE render(VALUE self, VALUE source)
{
    return format_page(source, 0);
}

static VALUE outline(VALUE self, VALUE source)
{
    return format_page(source, 1);
}

void Init_page_text(void)
{
    VALUE mod = rb_define_module("PageText");
    rb_define_singleton_method(mod, "render", render, 1);
    rb_define_singleton_method(mod, "outline", outline, 1);
}
`,
  };
}
