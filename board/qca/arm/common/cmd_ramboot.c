#include <common.h>
#include <command.h>
#include <errno.h>
#include <malloc.h>

#include <u-boot/rsa.h>
extern int verify_image(const char *data, size_t size, const char *keyname);

static int do_ramboot(cmd_tbl_t *cmdtp, int flag, int argc, char *const argv[])
{
	char *tftp_argv[] = {"tftpboot", "0x44000000", "0000000000", NULL};
	char *bootm_argv[] = {"bootm", NULL};
	char bootm_addr[32] = {0};
	int valid = 0;
	uint32_t img_len = 0;
	const char *env;
	char *image_start = (char *)0x44000000;

	if (do_tftpb(cmdtp, 0, 3, tftp_argv))
		return -ENOENT;

	env = getenv("filesize");
	img_len = simple_strtoul(env, NULL, 16);

	printf("Verifying... ");
	valid = verify_image(image_start, img_len, "000000");
	if (!valid)
	{
		printf("pass\n");

		image_start += RSA2048_BYTES;
		snprintf(bootm_addr, sizeof(bootm_addr), "%p", image_start);
		bootm_argv[1] = bootm_addr;
		printf("Boot address: %s\n", bootm_argv[1]);

		if (do_bootm(cmdtp, 0, 2, bootm_argv))
			return -ENOENT;
	}
	else
	{
		printf("fail\n");
		return -ENOENT;
	}

	return 0;
}

U_BOOT_CMD(ramboot, 1, 0, do_ramboot,
	   "Upload image and boot from RAM\n",
	   "Upload image and boot from RAM\n");
