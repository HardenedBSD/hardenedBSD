/*-
 * Copyright (c) 2014-2025, by Shawn Webb <shawn.webb@hardenedbsd.org>
 * Copyright (c) 2014-2017, by Oliver Pinter <oliver.pinter@hardenedbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * $FreeBSD$
 */

#include <sys/cdefs.h>

#include "opt_pax.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/fcntl.h>
#include <sys/imgact.h>
#include <sys/imgact_elf.h>
#include <sys/jail.h>
#include <sys/ktr.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/namei.h>
#include <sys/pax.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>

#include "hbsd_pax_internal.h"

FEATURE(hbsd_hardening, "Various hardening features.");

#ifdef PAX_HARDENING
static int pax_procfs_harden_global = PAX_FEATURE_SIMPLE_ENABLED;
static int pax_randomize_pids_global = PAX_FEATURE_SIMPLE_ENABLED;
static int pax_init_hardening_global = PAX_FEATURE_SIMPLE_ENABLED;
static int pax_insecure_kmod_global = PAX_FEATURE_SIMPLE_DISABLED;
static int harden_rtld_global = PAX_FEATURE_SIMPLE_ENABLED;
static int harden_shm_global = PAX_FEATURE_OPTOUT;
#else
static int pax_procfs_harden_global = PAX_FEATURE_SIMPLE_DISABLED;
static int pax_randomize_pids_global = PAX_FEATURE_SIMPLE_DISABLED;
static int pax_init_hardening_global = PAX_FEATURE_SIMPLE_DISABLED;
static int pax_insecure_kmod_global = PAX_FEATURE_SIMPLE_ENABLED;
static int harden_rtld_global = PAX_FEATURE_SIMPLE_DISABLED;
static int harden_shm_global = PAX_FEATURE_OPTIN;
#endif

static int pax_kmod_load_disable = PAX_FEATURE_SIMPLE_DISABLED;
static int prohibit_ptrace_capsicum_global = PAX_FEATURE_OPTOUT;
static int prohibit_ptrace_syscall_global = PAX_FEATURE_SIMPLE_ENABLED;
static int harden_tty_global = PAX_FEATURE_SIMPLE_ENABLED;

TUNABLE_INT("hardening.procfs_harden", &pax_procfs_harden_global);
TUNABLE_INT("hardening.randomize_pids", &pax_randomize_pids_global);
TUNABLE_INT("hardening.insecure_kmod", &pax_insecure_kmod_global);
TUNABLE_INT("hardening.kmod_load_disable", &pax_kmod_load_disable);
TUNABLE_INT("hardening.harden_rtld", &harden_rtld_global);
TUNABLE_INT("hardening.prohibit_ptrace_capsicum", &prohibit_ptrace_capsicum_global);
TUNABLE_INT("hardening.prohibit_ptrace_syscall", &prohibit_ptrace_syscall_global);
TUNABLE_INT("hardening.harden_tty", &harden_tty_global);
TUNABLE_INT("hardening.harden_shm", &harden_shm_global);

#ifdef PAX_SYSCTLS
SYSCTL_DECL(_hardening_pax);

SYSCTL_HBSD_2STATE(pax_procfs_harden_global, pr_hbsd.hardening.procfs_harden,
    _hardening, procfs_harden,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_SECURE,
    "Harden procfs, disabling write of /proc/pid/mem");
SYSCTL_HBSD_2STATE_GLOBAL(pax_insecure_kmod_global, _hardening, insecure_kmod,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_SECURE,
    "Enable loading of insecure kernel modules");
SYSCTL_HBSD_2STATE(harden_rtld_global, pr_hbsd.hardening.harden_rtld,
    _hardening, harden_rtld,
    CTLTYPE_INT|CTLFLAG_PRISON|CTLFLAG_RWTUN|CTLFLAG_SECURE|CTLFLAG_PLEDGE,
    "Harden RTLD");
SYSCTL_HBSD_2STATE(harden_tty_global,
    pr_hbsd.hardening.harden_tty,
    _hardening, harden_tty,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_PRISON|CTLFLAG_SECURE,
    "Harden the TTY layer");

SYSCTL_HBSD_4STATE(harden_shm_global,
    pr_hbsd.hardening.harden_shm,
    _hardening, harden_shm,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_PRISON|CTLFLAG_SECURE);

SYSCTL_HBSD_2STATE(prohibit_ptrace_syscall_global,
    pr_hbsd.hardening.prohibit_ptrace_syscall,
    _hardening, prohibit_ptrace_syscall,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_PRISON|CTLFLAG_SECURE,
    "Prohibit syscall over ptrace boundary");
SYSCTL_HBSD_4STATE(prohibit_ptrace_capsicum_global,
    pr_hbsd.hardening.prohibit_ptrace_capsicum,
    _hardening, prohibit_ptrace_capsicum,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_PRISON|CTLFLAG_SECURE);

static int sysctl_pax_kmod_load_disable(SYSCTL_HANDLER_ARGS);
SYSCTL_PROC(_hardening_pax, OID_AUTO, kmod_load_disable,
    CTLTYPE_INT|CTLFLAG_RWTUN|CTLFLAG_SECURE, NULL, 0,
    sysctl_pax_kmod_load_disable, "I",
    "Entirely disable loading of kernel modules.");

#endif

#ifdef PAX_JAIL_SUPPORT
SYSCTL_DECL(_security_jail_param_hardening);
SYSCTL_JAIL_PARAM(_hardening, harden_rtld,
    CTLTYPE_INT | CTLFLAG_RD, "I", "RTLD Hardening");
SYSCTL_JAIL_PARAM(_hardening, harden_tty,
    CTLTYPE_INT | CTLFLAG_RD, "I", "TTY Layer Hardening");
SYSCTL_JAIL_PARAM(_hardening, harden_shm,
    CTLTYPE_INT | CTLFLAG_RD, "I", "SHM hardening");
SYSCTL_JAIL_PARAM(_hardening, prohibit_ptrace_capsicum,
    CTLTYPE_INT | CTLFLAG_RD, "I", "Prohibit tracing capsicumized processes");
#endif

#if 0
#ifdef PAX_JAIL_SUPPORT
SYSCTL_JAIL_PARAM(hardening, procfs_harden,
    CTLTYPE_INT | CTLFLAG_RD, "I",
    "disabling write of /proc/pid/mem");
#endif
#endif

bool
pax_insecure_kmod(void)
{

	return (pax_insecure_kmod_global == PAX_FEATURE_SIMPLE_ENABLED);
}

bool
pax_kmod_load_disabled(void)
{

	return (pax_kmod_load_disable > 0);
}

static void
pax_hardening_sysinit(void)
{
	pax_state_t old_state;

	old_state = pax_procfs_harden_global;
	if (!pax_feature_simple_validate_state(&pax_procfs_harden_global)) {
		printf("[HBSD HARDENING] WARNING, invalid settings in loader.conf!"
		    " (hardening.procfs_harden = %d)\n", old_state);
	}
	if (bootverbose) {
		printf("[HBSD HARDENING] procfs hardening: %s\n",
		    pax_status_simple_str[pax_procfs_harden_global]);
	}

	old_state = pax_randomize_pids_global;
	if (!pax_feature_simple_validate_state(&pax_randomize_pids_global)) {
		printf("[HBSD HARDENING] WARNING, invalid settings in loader.conf!"
		    " (hardening.randomize_pids = %d)\n", old_state);
	}
	if (bootverbose) {
		printf("[HBSD HARDENING] randomize pids: %s\n",
		    pax_status_simple_str[pax_randomize_pids_global]);
	}

	(void)pax_feature_simple_validate_state(&pax_init_hardening_global);
	if (bootverbose) {
		printf("[HBSD HARDENING] unset insecure init variables: %s\n",
		    pax_status_simple_str[pax_init_hardening_global]);
	}

	old_state = prohibit_ptrace_capsicum_global;
	if (!pax_feature_validate_state(&prohibit_ptrace_capsicum_global)) {
		printf("[HBSD HARDENING] WARNING, invalid settings in loader.conf!"
		    " (hardening.prohibit_ptrace_capsicum = %d)\n", old_state);
	}

	old_state = prohibit_ptrace_syscall_global;
	if (!pax_feature_simple_validate_state(&prohibit_ptrace_syscall_global)) {
		printf("[HBSD HARDENING] WARNING, invalid settings in loader.conf!"
		    " (hardening.prohibit_ptrace_syscall = %d)\n", old_state);
	}

	old_state = harden_shm_global;
	if (!pax_feature_validate_state(&harden_shm_global)) {
		printf("[HBSD HARDENING] WARNING, invalid settings in loader.conf!"
		    " (hardening.harden_shm = %d\n", old_state);
	}
}
SYSINIT(pax_hardening, SI_SUB_PAX, SI_ORDER_SECOND, pax_hardening_sysinit, NULL);

int
pax_hardening_init_prison(struct prison *pr, struct vfsoptlist *opts)
{
	struct prison *pr_p;
	int error;

	CTR2(KTR_PAX, "%s: Setting prison %s PaX variables\n",
	    __func__, pr->pr_name);

	error = 0;
	if (pr == &prison0) {
		/* prison0 has no parent, use globals */
		pr->pr_hbsd.hardening.procfs_harden =
		    pax_procfs_harden_global;
		pr->pr_hbsd.hardening.harden_rtld = harden_rtld_global;
		pr->pr_allow &= ~(PR_ALLOW_UNPRIV_DEBUG);
		pr->pr_hbsd.hardening.prohibit_ptrace_capsicum =
		    prohibit_ptrace_capsicum_global;
		pr->pr_hbsd.hardening.prohibit_ptrace_syscall =
		    prohibit_ptrace_syscall_global;
		pr->pr_hbsd.hardening.harden_tty = harden_tty_global;
		pr->pr_hbsd.hardening.harden_shm = harden_shm_global;
	} else {
		KASSERT(pr->pr_parent != NULL,
		   ("%s: pr->pr_parent == NULL", __func__));
		pr_p = pr->pr_parent;

		pr->pr_hbsd.hardening.procfs_harden =
		    pr_p->pr_hbsd.hardening.procfs_harden;
		pr->pr_hbsd.hardening.harden_rtld =
		    pr_p->pr_hbsd.hardening.harden_rtld;
		pr->pr_hbsd.hardening.prohibit_ptrace_capsicum =
		    pr_p->pr_hbsd.hardening.prohibit_ptrace_capsicum;
		pr->pr_hbsd.hardening.prohibit_ptrace_syscall =
		    pr_p->pr_hbsd.hardening.prohibit_ptrace_syscall;
		pr->pr_hbsd.hardening.harden_tty =
		    pr_p->pr_hbsd.hardening.harden_tty;
		pr->pr_hbsd.hardening.harden_shm =
		    pr_p->pr_hbsd.hardening.harden_shm;
		error = pax_handle_prison_param(opts, "hardening.harden_rtld",
		    &(pr->pr_hbsd.hardening.harden_rtld));
		if (error) {
			return (error);
		}
		error = pax_handle_prison_param(opts, "hardening.harden_tty",
		    &(pr->pr_hbsd.hardening.harden_tty));
		if (error) {
			return (error);
		}
		error = pax_handle_prison_param(opts, "hardening.harden_shm",
		    &(pr->pr_hbsd.hardening.harden_shm));
		if (error) {
			return (error);
		}
		error = pax_handle_prison_param(opts, "hardening.prohibit_ptrace_capsicum",
		    &(pr->pr_hbsd.hardening.prohibit_ptrace_capsicum));
		if (error) {
			return (error);
		}
		error = pax_handle_prison_param(opts, "hardening.prohibit_ptrace_syscall",
		    &(pr->pr_hbsd.hardening.prohibit_ptrace_syscall));
	}

	return (error);
}

pax_flag_t
pax_hardening_setup_flags(struct image_params *imgp, struct thread *td,
    pax_flag_t mode)
{
	struct prison *pr;
	pax_flag_t flags;
	uint32_t status;

	flags = 0;
	status = 0;
	pr = pax_get_prison_td(td);

	status = pr->pr_hbsd.hardening.harden_shm;
	if (status == PAX_FEATURE_DISABLED) {
		flags &= ~PAX_NOTE_HARDEN_SHM;
		flags |= PAX_NOTE_NOHARDEN_SHM;
		goto ptrace_capsicum_prohibit;
	}
	if (status == PAX_FEATURE_FORCE_ENABLED) {
		flags |= PAX_NOTE_HARDEN_SHM;
		flags &= ~PAX_NOTE_NOHARDEN_SHM;
		goto ptrace_capsicum_prohibit;
	}

	if (status == PAX_FEATURE_OPTIN) {
		if ((mode & PAX_NOTE_HARDEN_SHM) == PAX_NOTE_HARDEN_SHM) {
			flags |= PAX_NOTE_HARDEN_SHM;
			flags &= ~PAX_NOTE_NOHARDEN_SHM;
		} else {
			flags &= ~PAX_NOTE_HARDEN_SHM;
			flags |= PAX_NOTE_NOHARDEN_SHM;
		}
		goto ptrace_capsicum_prohibit;
	}

	if (status == PAX_FEATURE_OPTOUT) {
		if ((mode & PAX_NOTE_NOHARDEN_SHM) == PAX_NOTE_NOHARDEN_SHM) {
			flags &= ~PAX_NOTE_HARDEN_SHM;
			flags |= PAX_NOTE_NOHARDEN_SHM;
		} else {
			flags |= PAX_NOTE_HARDEN_SHM;
			flags &= ~PAX_NOTE_NOHARDEN_SHM;
		}
		goto ptrace_capsicum_prohibit;
	}

	flags |= PAX_NOTE_HARDEN_SHM;
	flags &= ~PAX_NOTE_NOHARDEN_SHM;

ptrace_capsicum_prohibit:
	status = pr->pr_hbsd.hardening.prohibit_ptrace_capsicum;
	if (status == PAX_FEATURE_DISABLED) {
		flags &= ~PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
		flags |= PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		return (flags);
	}
	if (status == PAX_FEATURE_FORCE_ENABLED) {
		flags |= PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
		flags &= ~PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		return (flags);
	}

	if (status == PAX_FEATURE_OPTIN) {
		if ((mode & PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM) ==
		    PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM) {
			flags |= PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
			flags &= ~PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		} else {
			flags &= ~PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
			flags |= PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		}
		return (flags);
	}

	if (status == PAX_FEATURE_OPTOUT) {
		if ((mode & PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM) ==
		    PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM) {
			flags &= ~PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
			flags |= PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		} else {
			flags |= PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
			flags &= ~PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;
		}
		return (flags);
	}

	flags |= PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM;
	flags &= ~PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM;

	return (flags);
}

int
pax_procfs_harden(struct thread *td)
{
	struct prison *pr;

	pr = pax_get_prison_td(td);

	return (pr->pr_hbsd.hardening.procfs_harden ? EPERM : 0);
}

int
pax_ptrace_syscall_prohibit(struct thread *td)
{
	struct prison *pr;

	pr = pax_get_prison_td(td);
	return (pr->pr_hbsd.hardening.prohibit_ptrace_syscall ? EPERM : 0);
}

bool
pax_ptrace_capsicum_prohibit(struct proc *p)
{
	pax_flag_t flags;

	KASSERT(p != NULL,
	    ("%s: p == NULL", __func__));

	flags = 0;
	pax_get_flags(p, &flags);

	if ((flags & PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM) ==
	    PAX_NOTE_PROHIBIT_PTRACE_CAPSICUM) {
		return (true);
	}

	if ((flags & PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM) ==
	    PAX_NOTE_NOPROHIBIT_PTRACE_CAPSICUM) {
		return (false);
	}

	return (true);
}

int
pax_harden_tty(struct thread *td)
{
	struct prison *pr;

	pr = pax_get_prison_td(td);
	return (pr->pr_hbsd.hardening.harden_tty ? EPERM : 0);
}

int
pax_harden_shm(struct thread *td)
{
	pax_flag_t flags;

	flags = 0;
	pax_get_flags(td->td_proc, &flags);

	if ((flags & PAX_NOTE_HARDEN_SHM) == PAX_NOTE_HARDEN_SHM) {
		return (true);
	}

	if ((flags & PAX_NOTE_NOHARDEN_SHM) == PAX_NOTE_NOHARDEN_SHM) {
		return (false);
	}

	return (true);
}

#ifdef PAX_SYSCTLS
static int
sysctl_pax_kmod_load_disable(SYSCTL_HANDLER_ARGS)
{
	int err, val;

	val = pax_kmod_load_disable;
	err = sysctl_handle_int(oidp, &val, sizeof(int), req);
	if (err || req->newptr == NULL) {
		return (err);
	}

	if (val < 0) {
		return (EINVAL);
	}

	switch (pax_kmod_load_disable) {
	case 0:
		/* FALLTHROUGH */
	case 1:
		pax_kmod_load_disable = val;
		break;
	default:
		return (EPERM);
	}

	return (0);

}
#endif /* PAX_SYSCTLS */

extern int randompid;

static void
pax_randomize_pids(void *dummy __unused)
{

	if (pax_randomize_pids_global == PAX_FEATURE_SIMPLE_DISABLED)
		return;

	sx_xlock(&allproc_lock);
	/* Steal the logic from FreeBSD's sysctl_kern_randompid */
	randompid = 100 + (arc4random() % 1024);
	sx_xunlock(&allproc_lock);
}
SYSINIT(pax_randomize_pids, SI_SUB_KTHREAD_INIT, SI_ORDER_MIDDLE+1,
    pax_randomize_pids, NULL);


static void
pax_init_hardening(void *dummy __unused)
{
	/*
	 * Never should be made available from the loader / outside
	 * the pax_init_hardening_global variable.
	 */
	if (pax_init_hardening_global == PAX_FEATURE_SIMPLE_DISABLED)
		return;

	kern_unsetenv("init_chroot");
	kern_unsetenv("init_exec");
	kern_unsetenv("init_path");
	kern_unsetenv("init_script");
	kern_unsetenv("init_shell");
}
SYSINIT(pax_init_hardening, SI_SUB_PAX, SI_ORDER_ANY,
    pax_init_hardening, NULL);

