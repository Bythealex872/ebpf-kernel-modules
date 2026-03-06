# Kbuild buscará un archivo llamado xdp_avx_decript_module.c
obj-m += xdp_avx_decript_module.o

# ¡Importante! La variable CFLAGS también debe llevar el nombre exacto del .o
CFLAGS_xdp_avx_decript_module.o := -O3 -mavx2

# Obtenemos la ruta a las cabeceras del kernel actual
KDIR := /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean