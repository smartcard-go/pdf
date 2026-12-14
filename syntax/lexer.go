package syntax

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
)

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokInt
	tokReal
	tokName
	tokString
	tokHexString
	tokLBracket
	tokRBracket
	tokDictOpen
	tokDictClose
	tokKeyword
)

type token struct {
	kind  tokenKind
	raw   []byte
	intV  int64
	realV float64
	pos   int
}

type lexer struct {
	data   []byte
	pos    int
	peeked *token
}

func newLexer(data []byte, offset int) *lexer {
	if offset < 0 {
		offset = 0
	}
	if offset > len(data) {
		offset = len(data)
	}
	return &lexer{data: data, pos: offset}
}

func (l *lexer) skipWSAndComments() {
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		if isWhitespace(c) {
			l.pos++
			continue
		}
		if c == '%' {
			for l.pos < len(l.data) && l.data[l.pos] != '\n' && l.data[l.pos] != '\r' {
				l.pos++
			}
			continue
		}
		break
	}
}

func (l *lexer) peek() (token, error) {
	if l.peeked != nil {
		return *l.peeked, nil
	}
	tok, err := l.next()
	if err != nil {
		return token{}, err
	}
	l.peeked = &tok
	return tok, nil
}

func (l *lexer) next() (token, error) {
	if l.peeked != nil {
		tok := *l.peeked
		l.peeked = nil
		return tok, nil
	}
	l.skipWSAndComments()
	if l.pos >= len(l.data) {
		return token{kind: tokEOF, pos: l.pos}, nil
	}
	start := l.pos
	c := l.data[l.pos]

	switch c {
	case '[':
		l.pos++
		return token{kind: tokLBracket, pos: start}, nil
	case ']':
		l.pos++
		return token{kind: tokRBracket, pos: start}, nil
	case '<':
		if l.pos+1 < len(l.data) && l.data[l.pos+1] == '<' {
			l.pos += 2
			return token{kind: tokDictOpen, pos: start}, nil
		}
		return l.readHexString()
	case '>':
		if l.pos+1 < len(l.data) && l.data[l.pos+1] == '>' {
			l.pos += 2
			return token{kind: tokDictClose, pos: start}, nil
		}
		l.pos++
		return token{kind: tokKeyword, raw: []byte{'>'}, pos: start}, nil
	case '(':
		return l.readLiteralString()
	case '/':
		return l.readName()
	default:
		return l.readNumberOrKeyword()
	}
}

func (l *lexer) readLiteralString() (token, error) {
	start := l.pos
	l.pos++ // skip '('
	depth := 1
	var out bytes.Buffer
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		l.pos++
		switch c {
		case '(':
			depth++
			out.WriteByte('(')
		case ')':
			depth--
			if depth == 0 {
				return token{kind: tokString, raw: out.Bytes(), pos: start}, nil
			}
			out.WriteByte(')')
		case '\r':
			// Per ISO 32000-2 §7.3.4.2, unescaped CR or CRLF becomes LF.
			if l.pos < len(l.data) && l.data[l.pos] == '\n' {
				l.pos++
			}
			out.WriteByte('\n')
		case '\\':
			if l.pos >= len(l.data) {
				return token{}, fmt.Errorf("syntax: unterminated escape in literal string at %d", start)
			}
			esc := l.data[l.pos]
			l.pos++
			switch esc {
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case '(', ')', '\\':
				out.WriteByte(esc)
			case '\r':
				if l.pos < len(l.data) && l.data[l.pos] == '\n' {
					l.pos++
				}
			case '\n':
				// line continuation
			default:
				if esc >= '0' && esc <= '7' {
					val := int(esc - '0')
					for k := 0; k < 2 && l.pos < len(l.data); k++ {
						d := l.data[l.pos]
						if d < '0' || d > '7' {
							break
						}
						val = val*8 + int(d-'0')
						l.pos++
					}
					out.WriteByte(byte(val & 0xFF))
				} else {
					out.WriteByte(esc)
				}
			}
		default:
			out.WriteByte(c)
		}
	}
	return token{}, fmt.Errorf("syntax: unterminated literal string at %d", start)
}

func (l *lexer) readHexString() (token, error) {
	start := l.pos
	l.pos++ // skip '<'
	var nibbles []byte
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		l.pos++
		if c == '>' {
			if len(nibbles)%2 == 1 {
				nibbles = append(nibbles, 0)
			}
			out := make([]byte, len(nibbles)/2)
			for i := range out {
				out[i] = (nibbles[2*i] << 4) | nibbles[2*i+1]
			}
			return token{kind: tokHexString, raw: out, pos: start}, nil
		}
		if isWhitespace(c) {
			continue
		}
		v, ok := hexNibble(c)
		if !ok {
			return token{}, fmt.Errorf("syntax: invalid hex character %q in hex string at %d", c, l.pos-1)
		}
		nibbles = append(nibbles, v)
	}
	return token{}, fmt.Errorf("syntax: unterminated hex string at %d", start)
}

func (l *lexer) readName() (token, error) {
	start := l.pos
	l.pos++ // skip '/'
	var out bytes.Buffer
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		if isWhitespace(c) || isDelimiter(c) {
			break
		}
		if c == '#' && l.pos+2 < len(l.data) {
			hi, ok1 := hexNibble(l.data[l.pos+1])
			lo, ok2 := hexNibble(l.data[l.pos+2])
			if ok1 && ok2 {
				out.WriteByte((hi << 4) | lo)
				l.pos += 3
				continue
			}
		}
		out.WriteByte(c)
		l.pos++
	}
	return token{kind: tokName, raw: out.Bytes(), pos: start}, nil
}

func (l *lexer) readNumberOrKeyword() (token, error) {
	start := l.pos
	for l.pos < len(l.data) {
		c := l.data[l.pos]
		if isWhitespace(c) || isDelimiter(c) {
			break
		}
		l.pos++
	}
	raw := l.data[start:l.pos]
	s := string(raw)
	if isPDFInt(s) {
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return token{kind: tokInt, raw: raw, intV: iv, pos: start}, nil
		}
	}
	if isPDFReal(s) {
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return token{kind: tokReal, raw: raw, realV: fv, pos: start}, nil
		}
	}
	return token{kind: tokKeyword, raw: raw, pos: start}, nil
}

func isPDFInt(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[0] == '+' || s[0] == '-' {
		i = 1
	}
	if i >= len(s) {
		return false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isPDFReal(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[0] == '+' || s[0] == '-' {
		i = 1
	}
	dots := 0
	digits := 0
	for ; i < len(s); i++ {
		switch {
		case s[i] == '.':
			dots++
		case s[i] >= '0' && s[i] <= '9':
			digits++
		default:
			return false
		}
	}
	return dots == 1 && digits > 0
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// parseObject parses a single PDF object (possibly an IndirectRef `N G R`).
func (l *lexer) parseObject() (Object, error) {
	tok, err := l.next()
	if err != nil {
		return nil, err
	}
	return l.parseFromToken(tok)
}

func (l *lexer) parseFromToken(tok token) (Object, error) {
	switch tok.kind {
	case tokEOF:
		return nil, io.EOF
	case tokInt:
		// Look ahead for `Num Gen R` indirect reference.
		savedPos := l.pos
		savedPeek := l.peeked
		t2, err2 := l.next()
		if err2 == nil && t2.kind == tokInt && t2.intV >= 0 && tok.intV >= 0 {
			t3, err3 := l.next()
			if err3 == nil && t3.kind == tokKeyword && bytes.Equal(t3.raw, []byte("R")) {
				return IndirectRef{Num: int(tok.intV), Gen: int(t2.intV)}, nil
			}
		}
		l.pos = savedPos
		l.peeked = savedPeek
		return Int(tok.intV), nil
	case tokReal:
		return Real(tok.realV), nil
	case tokName:
		return Name(tok.raw), nil
	case tokString:
		return String{Bytes: tok.raw, Hex: false}, nil
	case tokHexString:
		return String{Bytes: tok.raw, Hex: true}, nil
	case tokLBracket:
		arr := NewArray()
		for {
			nt, err := l.peek()
			if err != nil {
				return nil, err
			}
			if nt.kind == tokEOF {
				return nil, fmt.Errorf("syntax: unterminated array at %d", tok.pos)
			}
			if nt.kind == tokRBracket {
				_, _ = l.next()
				return arr, nil
			}
			elem, err := l.parseObject()
			if err != nil {
				return nil, err
			}
			arr.Append(elem)
		}
	case tokDictOpen:
		d := NewDict()
		for {
			nt, err := l.next()
			if err != nil {
				return nil, err
			}
			if nt.kind == tokEOF {
				return nil, fmt.Errorf("syntax: unterminated dictionary at %d", tok.pos)
			}
			if nt.kind == tokDictClose {
				return d, nil
			}
			if nt.kind != tokName {
				return nil, fmt.Errorf("syntax: expected Name key in dictionary at %d, got kind %d (%q)", nt.pos, nt.kind, nt.raw)
			}
			val, err := l.parseObject()
			if err != nil {
				return nil, err
			}
			d.Set(Name(nt.raw), val)
		}
	case tokKeyword:
		switch string(tok.raw) {
		case "true":
			return Bool(true), nil
		case "false":
			return Bool(false), nil
		case "null":
			return Null{}, nil
		default:
			return nil, fmt.Errorf("syntax: unexpected keyword %q at %d", tok.raw, tok.pos)
		}
	default:
		return nil, errors.New("syntax: unexpected token")
	}
}
