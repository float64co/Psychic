/* readable.h - guess whether a string is something a person would read. */
#ifndef READABLE_H
#define READABLE_H

/* True for words, sentences, paths, URLs, addresses and settings; false for
 * the fragments that binary data produces. It is only a guess. */
int readable_text(const char *utf8);

#endif
