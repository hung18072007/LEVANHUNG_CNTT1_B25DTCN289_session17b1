import sys

raw_logs = []
processed_logs = []

while True:
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")

    choice = input("Chọn chức năng (1-4): ").strip()

    match choice:
        case "1":
            print("--- NẠP DỮ LIỆU LOG ---")
            user_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")

            trash_chars = "!@#$"
            translation_table = str.maketrans("", "", trash_chars)
            cleaned_str = user_input.translate(translation_table)

            parts = cleaned_str.split(";")
            raw_logs = []
            for log in parts:
                clean_log = log.strip()
                if clean_log != "":
                    raw_logs.append(clean_log)

            print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")

        case "2":
            print("--- LỌC CẢNH BÁO ---")
            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
                continue

            processed_logs = []
            for log in raw_logs:
                lower_log = log.lower()
                
                check_error = lower_log.find("error")
                check_critical = lower_log.find("critical")
                
                if check_error >= 0:
                    processed_logs.append(log)
                elif check_critical >= 0:
                    processed_logs.append(log)

            print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
            for log in processed_logs:
                print(f"- {log}")

        case "3":
            print("--- MÃ HÓA IP ---")
            if len(raw_logs) == 0:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1.")
                continue

            secure_report = []
            for log in processed_logs:
                words = log.split(" ")
                new_words = []
                for word in words:
                    ip_parts = word.split(".")
                    
                    check_dot = word.find(".")
                    if check_dot >= 0:
                        if len(ip_parts) == 4:
                            masked_ip = f"{ip_parts[0]}.{ip_parts[1]}.*.*"
                            new_words.append(masked_ip)
                        else:
                            new_words.append(word)
                    else:
                        new_words.append(word)
                        
                secure_report.append(" ".join(new_words))

            print("Báo cáo log an toàn:")
            count = 1
            for log in secure_report:
                print(f"{count}. {log}")
                count += 1

        case "4":
            print("Hệ thống đang đóng. Tạm biệt!")
            sys.exit()

        case _:
            print("Lựa chọn không đúng, vui lòng nhập lại.")