/*
 * The sandbox's sound card: an ALSA plugin that hands every stream an app opens to zts, outside the sandbox.
 *
 * For each stream it makes a pipe, gives the end to read from to zts over a socket, and writes the samples into the
 * other one. zts plays it with a `pw-cat` of its own, so several streams at once are mixed by the sound server. What
 * the player has taken out of the pipe is the position of the "card", so the app is woken like it is by real hardware.
 * There is nothing to record from.
 *
 * Build: cc -shared -fPIC -DPIC -O2 -Wall -Wextra -Werror -o zts-alsa.so zts_pcm.c -lasound   (-m32 for 32-bit games)
 */
#define _GNU_SOURCE
#include <alsa/asoundlib.h>
#include <alsa/pcm_external.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define ZTS_SOCKET "/run/zts/audio.sock"
#define MAX_BUFFER (256 * 1024)

/* Read by `audio.rs`: keep the two alike. */
struct hello {
	uint32_t magic, rate, channels, format; /* format: 0 = S16_LE, 1 = S32_LE, 2 = FLOAT_LE */
};
#define HELLO_MAGIC 0x31415a54u

struct card {
	snd_pcm_ioplug_t io;
	int out;              /* the pipe's end to write to */
	int in;               /* kept open: without a reader a write would end the app with SIGPIPE */
	uint64_t written;     /* bytes since the last prepare */
	size_t frame;         /* bytes of one frame */
	snd_pcm_uframes_t avail_min;
};

static void close_pipe(struct card *c)
{
	if (c->out >= 0)
		close(c->out);
	if (c->in >= 0)
		close(c->in);
	c->out = c->in = -1;
}

/* Bytes of this stream the player has not taken yet. */
static uint64_t pending(struct card *c)
{
	int n = 0;
	if (c->out < 0 || ioctl(c->out, FIONREAD, &n) < 0 || n < 0)
		return 0;
	return (uint64_t)n < c->written ? (uint64_t)n : c->written;
}

static snd_pcm_sframes_t card_pointer(snd_pcm_ioplug_t *io)
{
	struct card *c = io->private_data;
	return (snd_pcm_sframes_t)((c->written - pending(c)) / c->frame);
}

static int send_hello(int sock, const struct hello *h, int fd)
{
	union {
		struct cmsghdr align;
		char buf[CMSG_SPACE(sizeof(int))];
	} ctl;
	struct iovec iov = { (void *)h, sizeof(*h) };
	struct msghdr m;
	memset(&m, 0, sizeof(m));
	memset(&ctl, 0, sizeof(ctl));
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = ctl.buf;
	m.msg_controllen = sizeof(ctl.buf);
	struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	return sendmsg(sock, &m, MSG_NOSIGNAL) == (ssize_t)sizeof(*h) ? 0 : -EIO;
}

static int card_hw_params(snd_pcm_ioplug_t *io, snd_pcm_hw_params_t *params)
{
	struct card *c = io->private_data;
	struct hello h = { HELLO_MAGIC, io->rate, io->channels, 0 };
	struct sockaddr_un a = { .sun_family = AF_UNIX, .sun_path = ZTS_SOCKET };
	struct timeval limit = { .tv_sec = 3 };
	int p[2], sock, err = 0;
	char ok = 0;
	(void)params;

	switch (io->format) {
	case SND_PCM_FORMAT_S16_LE: h.format = 0; break;
	case SND_PCM_FORMAT_S32_LE: h.format = 1; break;
	case SND_PCM_FORMAT_FLOAT_LE: h.format = 2; break;
	default: return -EINVAL;
	}
	close_pipe(c);
	c->written = 0;
	c->frame = (size_t)snd_pcm_format_physical_width(io->format) / 8 * io->channels;
	if (pipe2(p, O_CLOEXEC) < 0)
		return -errno;
	c->in = p[0];
	c->out = p[1];
	/* Twice the buffer: a pipe counts whole pages, so a full buffer of small writes needs more than its bytes. */
	if (fcntl(c->out, F_SETPIPE_SZ, (int)(2 * io->buffer_size * c->frame)) < 0 && errno != EPERM)
		err = -errno;
	/* Only this end: the player waits for samples on the other one. */
	if (!err && fcntl(c->out, F_SETFL, O_NONBLOCK) < 0)
		err = -errno;
	sock = err ? -1 : socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0) {
		err = err ? err : -errno;
	} else {
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
		if (connect(sock, (struct sockaddr *)&a, sizeof(a)) < 0)
			err = -errno;
		else if ((err = send_hello(sock, &h, c->in)) == 0 && (recv(sock, &ok, 1, 0) != 1 || ok != 'K'))
			err = -EBUSY;
		close(sock);
	}
	if (err)
		close_pipe(c);
	return err;
}

static int card_hw_free(snd_pcm_ioplug_t *io)
{
	close_pipe(io->private_data);
	return 0;
}

static int card_sw_params(snd_pcm_ioplug_t *io, snd_pcm_sw_params_t *params)
{
	struct card *c = io->private_data;
	return snd_pcm_sw_params_get_avail_min(params, &c->avail_min);
}

static int card_prepare(snd_pcm_ioplug_t *io)
{
	struct card *c = io->private_data;
	/* A pipe has no "there is room for a period" signal, so a timer wakes the app and `poll_revents` decides. */
	long ns = (long)(io->period_size * 1000000000ull / io->rate / 4);
	struct itimerspec t;
	if (ns < 1000000)
		ns = 1000000;
	if (ns > 20000000)
		ns = 20000000;
	t.it_value.tv_sec = t.it_interval.tv_sec = 0;
	t.it_value.tv_nsec = t.it_interval.tv_nsec = ns;
	c->written = 0;
	return timerfd_settime(io->poll_fd, 0, &t, NULL) < 0 ? -errno : 0;
}

static int card_start(snd_pcm_ioplug_t *io)
{
	(void)io;
	return 0;
}

static int card_stop(snd_pcm_ioplug_t *io)
{
	(void)io;
	return 0;
}

static int card_poll_revents(snd_pcm_ioplug_t *io, struct pollfd *pfd, unsigned int nfds, unsigned short *revents)
{
	struct card *c = io->private_data;
	uint64_t ticks;
	snd_pcm_uframes_t queued = (c->frame ? pending(c) / c->frame : 0);
	*revents = 0;
	if (nfds != 1)
		return -EINVAL;
	if ((pfd->revents & POLLIN) && read(io->poll_fd, &ticks, sizeof(ticks)) < 0 && errno != EAGAIN)
		return -errno;
	if (queued >= io->buffer_size)
		return 0;
	if (io->buffer_size - queued >= (c->avail_min ? c->avail_min : io->period_size))
		*revents = POLLOUT;
	return 0;
}

static snd_pcm_sframes_t card_transfer(snd_pcm_ioplug_t *io, const snd_pcm_channel_area_t *areas, snd_pcm_uframes_t offset, snd_pcm_uframes_t size)
{
	struct card *c = io->private_data;
	const char *at = (const char *)areas->addr + (areas->first + areas->step * offset) / 8;
	size_t left = size * c->frame;
	int waited = 0;
	while (left) {
		ssize_t n = write(c->out, at, left);
		if (n > 0) {
			at += n;
			left -= (size_t)n;
			c->written += (uint64_t)n;
		} else if (n < 0 && errno == EINTR) {
			continue;
		} else if (n < 0 && errno == EAGAIN && waited++ < 1000) {
			/* Only when the pipe could not be made big enough. A frame is never left half written. */
			struct timespec ms = { 0, 1000000 };
			nanosleep(&ms, NULL);
		} else {
			return -EIO;
		}
	}
	return (snd_pcm_sframes_t)size;
}

static int card_drain(snd_pcm_ioplug_t *io)
{
	struct card *c = io->private_data;
	struct timespec step = { 0, 5000000 };
	for (int i = 0; i < 600 && pending(c); i++)
		nanosleep(&step, NULL);
	return 0;
}

static int card_close(snd_pcm_ioplug_t *io)
{
	struct card *c = io->private_data;
	close_pipe(c);
	close(io->poll_fd);
	free(c);
	return 0;
}

static const snd_pcm_ioplug_callback_t callbacks = {
	.start = card_start,
	.stop = card_stop,
	.pointer = card_pointer,
	.transfer = card_transfer,
	.close = card_close,
	.hw_params = card_hw_params,
	.hw_free = card_hw_free,
	.sw_params = card_sw_params,
	.prepare = card_prepare,
	.drain = card_drain,
	.poll_revents = card_poll_revents,
};

static int limits(snd_pcm_ioplug_t *io, unsigned int channels)
{
	static const unsigned int access[] = { SND_PCM_ACCESS_RW_INTERLEAVED, SND_PCM_ACCESS_MMAP_INTERLEAVED };
	static const unsigned int formats[] = { SND_PCM_FORMAT_S16_LE, SND_PCM_FORMAT_S32_LE, SND_PCM_FORMAT_FLOAT_LE };
	int e;
	if ((e = snd_pcm_ioplug_set_param_list(io, SND_PCM_IOPLUG_HW_ACCESS, 2, access)) < 0 ||
	    (e = snd_pcm_ioplug_set_param_list(io, SND_PCM_IOPLUG_HW_FORMAT, 3, formats)) < 0 ||
	    (e = snd_pcm_ioplug_set_param_minmax(io, SND_PCM_IOPLUG_HW_CHANNELS, 1, channels)) < 0 ||
	    (e = snd_pcm_ioplug_set_param_minmax(io, SND_PCM_IOPLUG_HW_RATE, 8000, 192000)) < 0 ||
	    (e = snd_pcm_ioplug_set_param_minmax(io, SND_PCM_IOPLUG_HW_PERIOD_BYTES, 128, MAX_BUFFER / 2)) < 0 ||
	    (e = snd_pcm_ioplug_set_param_minmax(io, SND_PCM_IOPLUG_HW_BUFFER_BYTES, 1024, MAX_BUFFER)) < 0)
		return e;
	return snd_pcm_ioplug_set_param_minmax(io, SND_PCM_IOPLUG_HW_PERIODS, 2, 1024);
}

/*
 * The name is that of ALSA's own `plug` on purpose: `.asoundrc` loads this file by its path, and where it is missing
 * (a 32-bit game without the 32-bit build) the same entry finds ALSA's `plug`, which takes the old way through a FIFO.
 */
SND_PCM_PLUGIN_DEFINE_FUNC(plug)
{
	long channels = 2;
	snd_config_t *n;
	struct card *c;
	int e;
	(void)root;

	if (stream != SND_PCM_STREAM_PLAYBACK)
		return -ENODEV;
	if (snd_config_search(conf, "slave.channels", &n) == 0 && snd_config_get_integer(n, &channels) < 0)
		return -EINVAL;
	if (channels < 1 || channels > 8)
		return -EINVAL;
	c = calloc(1, sizeof(*c));
	if (!c)
		return -ENOMEM;
	c->in = c->out = -1;
	c->io.version = SND_PCM_IOPLUG_VERSION;
	c->io.name = "zts sandbox output";
	c->io.flags = SND_PCM_IOPLUG_FLAG_MONOTONIC | SND_PCM_IOPLUG_FLAG_BOUNDARY_WA;
	c->io.callback = &callbacks;
	c->io.private_data = c;
	c->io.mmap_rw = 0;
	c->io.poll_events = POLLIN;
	c->io.poll_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (c->io.poll_fd < 0) {
		e = -errno;
		free(c);
		return e;
	}
	e = snd_pcm_ioplug_create(&c->io, name, stream, mode);
	if (e < 0) {
		close(c->io.poll_fd);
		free(c);
		return e;
	}
	e = limits(&c->io, (unsigned int)channels);
	if (e < 0) {
		snd_pcm_ioplug_delete(&c->io); /* calls card_close */
		return e;
	}
	*pcmp = c->io.pcm;
	return 0;
}
SND_PCM_PLUGIN_SYMBOL(plug);
