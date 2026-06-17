import sarif_om
import inspect
import pkgutil
import os

def find_class(package, class_name):
    for loader, module_name, is_pkg in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        try:
            module = __import__(module_name, fromlist=[class_name])
            if hasattr(module, class_name):
                obj = getattr(module, class_name)
                if inspect.isclass(obj) and obj.__name__ == class_name:
                    print(f"Found {class_name} in {module_name}: {os.path.abspath(module.__file__)}")
                    return True
        except Exception as e:
            pass
    return False

print("Searching for 'Driver' class in sarif_om...")
if not find_class(sarif_om, "Driver"):
    print("Driver class not found in sarif_om.")
else:
    print("Search complete.")