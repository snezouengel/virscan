import argparse
import sys
import time

# Импорт локальных модулей
from core import VirusTotalScanner, VirusTotalAPIError, RateLimitExceededError
import config


# Создаёт парсер аргументов командной строки
def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Анализатор файлов и URL-адресов с VirusTotal API v3",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--file", "-f", help="Путь к файлу для проверки")
    parser.add_argument("--url", "-u", help="URL-адрес для проверки")
    parser.add_argument("--hash", "-s", help="SHA-256 хеш файла")
    return parser


# Запускает интерактивный режим с меню
def interactive_mode(scanner: VirusTotalScanner) -> None:
    print("\nVIRUSTOTAL SCANNER — Интерактивный режим")

    while True:
        # Вывод меню
        print("\nВыберите действие:")
        print("  1 — Проверить файл")
        print("  2 — Проверить URL")
        print("  3 — Проверить по хешу (SHA-256)")
        print("  0 — Выход")

        choice = input("\n> ").strip()

        # Обработка выбора
        if choice == "0":
            print("Выход. До свидания!")
            break

        elif choice == "1":
            # Проверка файла
            file_path = input("Введите путь к файлу: ").strip()
            if not file_path:
                print("Путь не указан")
                continue
            try:
                report = scanner.scan_file(file_path)
                scanner.print_report(report)
                time.sleep(config.REQUEST_DELAY)
            except Exception as e:
                print(f"Ошибка: {e}")

        elif choice == "2":
            # Проверка URL
            url = input("Введите URL: ").strip()
            if not url:
                print("URL не указан")
                continue
            try:
                report = scanner.scan_url(url)
                scanner.print_report(report)
                time.sleep(config.REQUEST_DELAY)
            except Exception as e:
                print(f"Ошибка: {e}")

        elif choice == "3":
            # Проверка по хешу
            sha256 = input("Введите SHA-256 хеш: ").strip()
            if not sha256:
                print("Хеш не указан")
                continue
            try:
                report = scanner.scan_hash(sha256)
                if report:
                    scanner.print_report(report)
                else:
                    print("Файл не найден в базе VirusTotal")
                time.sleep(config.REQUEST_DELAY)
            except Exception as e:
                print(f"Ошибка: {e}")

        else:
            print("Неверный выбор")


# Точка входа в приложение
def main() -> None:
    parser = create_parser()
    args = parser.parse_args()

    # Нет аргументов — запускаем интерактивный режим
    if not args.file and not args.url and not args.hash:
        scanner = VirusTotalScanner()
        try:
            interactive_mode(scanner)
        finally:
            scanner.close()
        return

    # CLI режим
    scanner = VirusTotalScanner()
    try:
        if args.file:
            report = scanner.scan_file(args.file)
            scanner.print_report(report)

        elif args.url:
            report = scanner.scan_url(args.url)
            scanner.print_report(report)

        elif args.hash:
            report = scanner.scan_hash(args.hash)
            if report:
                scanner.print_report(report)
            else:
                print("Файл не найден в базе VirusTotal")

    except VirusTotalAPIError as e:
        print(f"Ошибка API: {e}", file=sys.stderr)
        sys.exit(1)
    except RateLimitExceededError as e:
        print(f"Лимит запросов превышен. Попробуйте позже.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        scanner.close()


if __name__ == "__main__":
    main()
