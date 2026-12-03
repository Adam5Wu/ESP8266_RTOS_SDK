The toolchain provides two builds of the Newlib C library (Newlib 4.6 in `toolchain-xtensa-esp8266` GCC 16):
full `"libc.a"` and the space-optimized `"libc_nano.a"`.

Patched `"libc_nano.a"` supports 64-bit integer (`%ll*`, `%j*`, `PRI*64`) and C99 length modifiers (`%z*`, `%t*`, `%hh*`) in `printf`-family functions, while omitting positional arguments (`%1$d`), 64-bit/C99/float `scanf` formats, and (by default) floating-point `printf` formatting. You can configure this via menuconfig (`CONFIG_NEWLIB_NANO_FORMAT` is enabled by default):
```
Component config --->
        Newlib --->
                [*] Enable 'nano' formatting options for printf/scanf family
                [ ]     Enable float formatting in nano printf (-u _printf_float)
```

Full `"libc.a"` adds positional argument support and full `printf`/`scanf` formatting at higher flash, stack, and heap cost. The historical stack/heap benchmark table below is preserved from the original upstream Newlib 2.2.0 port:

|||||||||||||||
|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
||Object||Origin newlib||||New newlib||||New newlib nano|||
|||||||||||||||
||||Start heap/byte|53000|||Start heap/byte|49184|||Start heap/byte||51824|
|||||||||||||||
||Fucntion||Stack/byte|Heap/byte|Heap cost/byte||Stack/byte|Heap/byte|Heap cost/byte||Stack/byte|Heap/byte|Heap cost/byte|
||isalnum||96|53000|0||80|49184|0||80|51824|0|
||isalpha||80|53000|0||64|49184|0||64|51824|0|
||isspace||80|53000|0||64|49184|0||64|51824|0|
|||||||||||||||
||atoi||160|53000|0||144|49184|0||144|51824|0|
||strtol||144|53000|0||128|49184|0||128|51824|0|
||atof||224|53000|0||208|49184|0||208|51824|0|
||atoff||224|53000|0||208|49184|0||208|51824|0|
||strtod||208|53000|0||192|49184|0||192|51824|0|
||strtof||208|53000|0||192|49184|0||192|51824|0|
|||||||||||||||
||asprintf||880|52616|384||1200|48800|384||608|51632|192|
||sscanf ||1552|53000|0||2032|49184|0||1120|51824|0|
|||||||||||||||
||gmtime||944|52616|384||1040|48576|608||1296|51512|312|
||localtime||160|53000|0||288|49184|0||288|51824|0|
||mktime||320|53000|0||448|49184|0||448|51824|0|
||asctime||768|52488|480||1264|48528|656||752|51464|360|
||settimeofday||336|53000|0||320|49184|0||320|51824|0|
||gettimeofday||480|53000|0||464|49184|0||464|51824|0|
||localtime_r||304|53000|0||432|49184|0||432|51824|0|
|||||||||||||||
||asprintf（64bit）||752|52424|576||1136|48336|848||608|51272|552|
||sscanf（64bit）||1056|53000|0||1376|49184|0||1040|51824|0|
