# C2 over ICMP

This project is a PoC of command and control over ICMP and is intended for educational use only.

## Требования

- Linux
- VirtualBox
- GCC
- zlib
- OpenSSL
- ncurses

## Сборка

```bash
gcc client.c -o client -lz -lcrypto
gcc c2.c -o c2 -lz -lcrypto
gcc operator.c -o operator -lncurses
```

## Настройка виртуальных машин

- IP-адрес C2 виртуальной машины должен соответствовать адресу, указанному в исходном коде. (192.168.67.20/24)
- Клонированные виртуальные машины должны иметь уникальные machine-id и MAC-адреса.

```bash
sudo rm /etc/machine-id
sudo systemd-machine-id-setup
```

## Запуск

- Запустить исполняемые файлы на соответствующих виртуальных машинах. 
- Клиентов может быть больше одного.

## Использование

- ↑ / ↓ — выбор клиента.
- Enter — подтверждение ввода.
- Ctrl+C — выход.

## Входные и выходные данные

- Вход: идентификатор клиента, команда.
- Выход: список клиентов, результат выполнения.

![Интерфейс оператора](assets/tui.png)
