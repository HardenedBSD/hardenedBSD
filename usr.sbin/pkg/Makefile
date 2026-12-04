.include <src.opts.mk>

PACKAGE=	pkg-bootstrap

PROG=	pkg
SRCS=	pkg.c rsa.c dns_utils.c config.c ecc.c hash.c mldsa.c
MAN=	pkg.7

CONFS=		HardenedBSD.conf
CONFS+=		HardenedBSD.pkgbase.conf
CONFS+=		HardenedBSD.pkgbase.tor.conf
CONFS+=		HardenedBSD.tor.conf

PKGCONF?=	HardenedBSD.conf
CONFSDIR=	/etc/pkg
CONFSMODE=	644

CFLAGS+=-I${SRCTOP}/contrib/libucl/include
.PATH:	${SRCTOP}/contrib/libucl/include
LIBADD=	archive der fetch jail pkgecc ucl crypto ssl util md

CFLAGS+=-I${SRCTOP}/contrib/libder/libder
CFLAGS+=-I${SRCTOP}/crypto/libecc/include

HAS_TESTS=
SUBDIR.${MK_TESTS}=	tests

.include <bsd.prog.mk>
