#include <iostream>
#include <exception>
#include "../include/UserStorage.h"

int main()
{
    try {
        UserStorage storage;
        std::cout << "Database connected successfully\n";
    }
    catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }

    return 0;
}