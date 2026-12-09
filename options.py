import sys

def options():

    print(f" 1. API Discover\n 2. API Attack Mapping\n 3. API Authentication Testing\n 99 Exit")
    option = int(input("Select option: "))

    if option == 99:
        print("Exiting...")
        sys.exit(0)
    
    elif option == 1:
        print("API Discover")
    
    
    elif option == 2:
        print("API Attack Mapping")

    elif option == 3:
        print("API Authentication Testing")
    
    else:
        print("Enter vaild Number")

    return option

    


     
    