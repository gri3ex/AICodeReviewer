# test file with intentional bad practices and security smells

API_KEY = "super_secret_token_12345"  # hardcoded secret
password = "admin123_password"        # hardcoded password

def calculate(user_input):
    # dangerous eval execution
    result = eval(user_input)
    return result

def run_cmd():
    cmd = input("enter command: ")
    print(calculate(cmd))