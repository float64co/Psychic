/* readable.c - guess whether a string is something a person would read. */
#include "readable.h"

#include <stdint.h>
#include <string.h>

static int is_upper(int c) { return c >= 'A' && c <= 'Z'; }
static int is_lower(int c) { return c >= 'a' && c <= 'z'; }
static int is_alpha(int c) { return is_upper(c) || is_lower(c); }
static int is_digit(int c) { return c >= '0' && c <= '9'; }
static int is_vowel(int c) { return c && strchr("aeiouyAEIOUY", c) != NULL; }

/* reads one UTF-8 character; the scanner has already validated it */
static uint32_t next_char(const unsigned char **p)
{
    uint32_t c = *(*p)++;
    if (c >= 0xc0) {
        c &= c >= 0xf0 ? 0x07 : c >= 0xe0 ? 0x0f : 0x1f;
        while ((**p & 0xc0) == 0x80)
            c = c << 6 | (*(*p)++ & 0x3f);
    }
    return c;
}

static int cjk(uint32_t c)
{
    return (c >= 0x3000 && c <= 0x9fff) || (c >= 0xac00 && c <= 0xd7af);
}

/* three or more non-ASCII characters in a row from one script: binary data
 * rarely manages that, while text in other languages always does */
static int foreign_text(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    uint32_t last = 0;
    int run = 0;
    while (*p) {
        uint32_t c = next_char(&p);
        if (c < 0x80) {
            run = 0;
            continue;
        }
        int near = c > last ? c - last < 0x100 : last - c < 0x100;
        run = run && (near || (cjk(c) && cjk(last))) ? run + 1 : 1;
        last = c;
        if (run >= 3)
            return 1;
    }
    return 0;
}

/* NAME=value, as in environments and configuration */
static int setting(const char *s)
{
    size_t n = 0;
    while (is_alpha(s[n]) || is_digit(s[n]) || s[n] == '_')
        n++;
    return n >= 2 && !is_digit(s[0]) && s[n] == '=' && s[n + 1];
}

/* A word is 3 or more letters with a vowel, cased as words are: lower, UPPER,
 * Capitalised or camelCase, but not rAnDoM. Returns the longest one. */
static int longest_word(const char *s)
{
    int best = 0;
    while (*s) {
        if (!is_alpha(*s)) {
            s++;
            continue;
        }
        int n = 0, vowels = 0, changes = 0;
        for (; is_alpha(s[n]); n++) {
            vowels += is_vowel(s[n]);
            if (n && is_upper(s[n]) != is_upper(s[n - 1]))
                changes++;
        }
        /* camelCase changes case at most twice per five letters or so */
        if (vowels && n >= 3 && n > best && changes <= 1 + n * 2 / 5)
            best = n;
        s += n;
    }
    return best;
}

int readable_text(const char *s)
{
    int len = 0, letters = 0, digits = 0, spaces = 0, odd = 0, dots = 0,
        high = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; len++) {
        uint32_t c = next_char(&p);
        if (c >= 0x80)
            high++;
        else if (is_alpha((int)c))
            letters++;
        else if (is_digit((int)c))
            digits++;
        else if (c == ' ' || c == '\t')
            spaces++;
        else if (!strchr(".,:;!?'\"-_/()<>[]@=&#%+*", (int)c))
            odd++;
        dots += c == '.' || c == ':';
    }
    if (!len)
        return 0;
    /* compiled code is full of "AVAUATUSH": register pushes read as text */
    if (!s[strspn(s, "AUVWSTH[]\\^_")])
        return 0;

    if (foreign_text(s))
        return 1;
    if (high * 3 > len)
        return 0; /* scattered non-ASCII: noise */

    int word = longest_word(s);
    if (strstr(s, "://"))
        return 1;
    if (setting(s))
        return 1;
    /* JSON is punctuation-heavy but very much for reading */
    if (word && (s[0] == '{' || s[0] == '[') && strstr(s, "\":"))
        return 1;
    /* paths */
    if ((s[0] == '/' || !strncmp(s, "./", 2) || !strncmp(s, "~/", 2)) &&
        word && !spaces && odd == 0)
        return 1;
    /* IP addresses, version numbers, dates and times */
    if (dots && digits >= 4 && digits * 2 > len && !letters && !odd)
        return 1;

    if (!word || odd * 8 > len)
        return 0;
    int plain = letters + digits + spaces + high;
    if (plain * 4 < len * 3)
        return 0;
    /* short strings have to be nearly all word */
    if (len < 8)
        return word * 4 >= len * 3 || (spaces && word >= 3);
    /* longer ones: mostly letters, or evidently several words */
    return (letters + high) * 2 >= len || (spaces >= 2 && word >= 3);
}
