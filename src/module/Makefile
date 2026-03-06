# Nombre del módulo final
MODULE_NAME := topdown_module

# Declaramos el módulo compuesto
obj-m += $(MODULE_NAME).o

# Lista de archivos que componen el módulo
$(MODULE_NAME)-y := my_module.o pmc.o

# ccflags-y: Flags de compilación
# -g: Para depuración
# -I$(src): INDISPENSABLE para encontrar pmu_trace.h en módulos externos
ccflags-y += -g -I$(src)

KDIR := /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean